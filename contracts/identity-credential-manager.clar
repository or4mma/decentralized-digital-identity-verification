;; Identity Credential Manager Contract
;; Manage verifiable credentials and identity proofs, enable selective data disclosure,
;; verify credential authenticity, maintain privacy standards, and ensure secure identity verification

;; Error constants
(define-constant ERR_UNAUTHORIZED (err u100))
(define-constant ERR_CREDENTIAL_NOT_FOUND (err u101))
(define-constant ERR_CREDENTIAL_EXPIRED (err u102))
(define-constant ERR_INVALID_ISSUER (err u103))
(define-constant ERR_CREDENTIAL_REVOKED (err u104))
(define-constant ERR_INVALID_PROOF (err u105))
(define-constant ERR_INSUFFICIENT_PRIVILEGES (err u106))
(define-constant ERR_CREDENTIAL_EXISTS (err u107))
(define-constant ERR_INVALID_ATTRIBUTES (err u108))

;; Contract constants
(define-constant CONTRACT_OWNER tx-sender)
(define-constant MAX_CREDENTIAL_VALIDITY_BLOCKS u144000) ;; ~1 year in blocks

;; Data structures
(define-map credentials
    { credential-id: (string-ascii 64) }
    {
        holder: principal,
        issuer: principal,
        credential-type: (string-ascii 32),
        attributes-hash: (buff 32),
        issued-at: uint,
        expires-at: uint,
        is-revoked: bool,
        verification-count: uint
    }
)

(define-map credential-proofs
    { proof-id: (string-ascii 64) }
    {
        credential-id: (string-ascii 64),
        proof-hash: (buff 32),
        disclosed-attributes: (list 10 (string-ascii 32)),
        verified-by: principal,
        verified-at: uint,
        is-valid: bool
    }
)

(define-map authorized-issuers
    { issuer: principal }
    {
        name: (string-ascii 64),
        authority-level: uint,
        is-active: bool,
        registered-at: uint,
        credentials-issued: uint
    }
)

(define-map user-credentials
    { holder: principal, index: uint }
    { credential-id: (string-ascii 64) }
)

(define-map user-credential-counts
    { holder: principal }
    { count: uint }
)

;; Authorization functions
(define-private (is-contract-owner (user principal))
    (is-eq user CONTRACT_OWNER)
)

(define-private (is-authorized-issuer (issuer principal))
    (match (map-get? authorized-issuers { issuer: issuer })
        issuer-data (get is-active issuer-data)
        false
    )
)

(define-private (is-credential-holder (credential-id (string-ascii 64)) (user principal))
    (match (map-get? credentials { credential-id: credential-id })
        credential (is-eq (get holder credential) user)
        false
    )
)

;; Credential management functions
(define-public (register-issuer (issuer principal) (name (string-ascii 64)) (authority-level uint))
    (begin
        (asserts! (is-contract-owner tx-sender) ERR_UNAUTHORIZED)
        (asserts! (is-none (map-get? authorized-issuers { issuer: issuer })) ERR_CREDENTIAL_EXISTS)
        (map-set authorized-issuers
            { issuer: issuer }
            {
                name: name,
                authority-level: authority-level,
                is-active: true,
                registered-at: stacks-block-height,
                credentials-issued: u0
            }
        )
        (ok true)
    )
)

(define-public (revoke-issuer (issuer principal))
    (begin
        (asserts! (is-contract-owner tx-sender) ERR_UNAUTHORIZED)
        (match (map-get? authorized-issuers { issuer: issuer })
            issuer-data
            (begin
                (map-set authorized-issuers
                    { issuer: issuer }
                    (merge issuer-data { is-active: false })
                )
                (ok true)
            )
            ERR_CREDENTIAL_NOT_FOUND
        )
    )
)

(define-public (issue-credential
    (credential-id (string-ascii 64))
    (holder principal)
    (credential-type (string-ascii 32))
    (attributes-hash (buff 32))
    (validity-blocks uint)
)
    (let (
        (capped-validity (if (> validity-blocks MAX_CREDENTIAL_VALIDITY_BLOCKS) MAX_CREDENTIAL_VALIDITY_BLOCKS validity-blocks))
        (expires-at (+ stacks-block-height capped-validity))
        (holder-count (default-to u0 (get count (map-get? user-credential-counts { holder: holder }))))
    )
        (asserts! (is-authorized-issuer tx-sender) ERR_UNAUTHORIZED)
        (asserts! (is-none (map-get? credentials { credential-id: credential-id })) ERR_CREDENTIAL_EXISTS)
        (asserts! (> validity-blocks u0) ERR_INVALID_ATTRIBUTES)
        
        ;; Create credential
        (map-set credentials
            { credential-id: credential-id }
            {
                holder: holder,
                issuer: tx-sender,
                credential-type: credential-type,
                attributes-hash: attributes-hash,
                issued-at: stacks-block-height,
                expires-at: expires-at,
                is-revoked: false,
                verification-count: u0
            }
        )
        
        ;; Add to user's credential list
        (map-set user-credentials
            { holder: holder, index: holder-count }
            { credential-id: credential-id }
        )
        
        ;; Update user credential count
        (map-set user-credential-counts
            { holder: holder }
            { count: (+ holder-count u1) }
        )
        
        ;; Update issuer stats
        (match (map-get? authorized-issuers { issuer: tx-sender })
            issuer-data
            (map-set authorized-issuers
                { issuer: tx-sender }
                (merge issuer-data { credentials-issued: (+ (get credentials-issued issuer-data) u1) })
            )
            false
        )
        
        (ok credential-id)
    )
)

(define-public (revoke-credential (credential-id (string-ascii 64)))
    (match (map-get? credentials { credential-id: credential-id })
        credential
        (begin
            (asserts! (or (is-eq tx-sender (get issuer credential))
                         (is-eq tx-sender (get holder credential))
                         (is-contract-owner tx-sender)) ERR_UNAUTHORIZED)
            (map-set credentials
                { credential-id: credential-id }
                (merge credential { is-revoked: true })
            )
            (ok true)
        )
        ERR_CREDENTIAL_NOT_FOUND
    )
)

(define-public (create-selective-proof
    (proof-id (string-ascii 64))
    (credential-id (string-ascii 64))
    (proof-hash (buff 32))
    (disclosed-attributes (list 10 (string-ascii 32)))
)
    (match (map-get? credentials { credential-id: credential-id })
        credential
        (begin
            (asserts! (is-credential-holder credential-id tx-sender) ERR_UNAUTHORIZED)
            (asserts! (not (get is-revoked credential)) ERR_CREDENTIAL_REVOKED)
            (asserts! (< stacks-block-height (get expires-at credential)) ERR_CREDENTIAL_EXPIRED)
            (asserts! (is-none (map-get? credential-proofs { proof-id: proof-id })) ERR_CREDENTIAL_EXISTS)
            
            (map-set credential-proofs
                { proof-id: proof-id }
                {
                    credential-id: credential-id,
                    proof-hash: proof-hash,
                    disclosed-attributes: disclosed-attributes,
                    verified-by: tx-sender,
                    verified-at: stacks-block-height,
                    is-valid: true
                }
            )
            
            ;; Update verification count
            (map-set credentials
                { credential-id: credential-id }
                (merge credential { verification-count: (+ (get verification-count credential) u1) })
            )
            
            (ok proof-id)
        )
        ERR_CREDENTIAL_NOT_FOUND
    )
)

;; Read-only functions
(define-read-only (get-credential (credential-id (string-ascii 64)))
    (map-get? credentials { credential-id: credential-id })
)

(define-read-only (get-proof (proof-id (string-ascii 64)))
    (map-get? credential-proofs { proof-id: proof-id })
)

(define-read-only (get-issuer-info (issuer principal))
    (map-get? authorized-issuers { issuer: issuer })
)

(define-read-only (verify-credential (credential-id (string-ascii 64)))
    (match (map-get? credentials { credential-id: credential-id })
        credential
        (ok {
            is-valid: (and (not (get is-revoked credential))
                          (< stacks-block-height (get expires-at credential))
                          (is-authorized-issuer (get issuer credential))),
            expires-at: (get expires-at credential),
            issuer: (get issuer credential),
            credential-type: (get credential-type credential)
        })
        ERR_CREDENTIAL_NOT_FOUND
    )
)

(define-read-only (get-user-credential-count (holder principal))
    (default-to u0 (get count (map-get? user-credential-counts { holder: holder })))
)

(define-read-only (get-user-credential (holder principal) (index uint))
    (map-get? user-credentials { holder: holder, index: index })
)
