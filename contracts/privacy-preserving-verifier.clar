;; Privacy Preserving Verifier Contract
;; Verify identity claims without revealing personal data, enable zero-knowledge proofs,
;; manage verification requests, track credential usage, and maintain user privacy control

;; Error constants
(define-constant ERR_UNAUTHORIZED (err u200))
(define-constant ERR_VERIFICATION_NOT_FOUND (err u201))
(define-constant ERR_INVALID_PROOF (err u202))
(define-constant ERR_VERIFICATION_EXPIRED (err u203))
(define-constant ERR_INSUFFICIENT_PRIVACY_LEVEL (err u204))
(define-constant ERR_VERIFICATION_REVOKED (err u205))
(define-constant ERR_INVALID_ZK_PROOF (err u206))
(define-constant ERR_VERIFICATION_EXISTS (err u207))
(define-constant ERR_INVALID_DISCLOSURE_RULES (err u208))

;; Contract constants
(define-constant CONTRACT_OWNER tx-sender)
(define-constant MIN_PRIVACY_LEVEL u3)
(define-constant MAX_VERIFICATION_VALIDITY_BLOCKS u1008) ;; ~1 week in blocks
(define-constant MAX_DISCLOSED_ATTRIBUTES u10)

;; Privacy levels
(define-constant PRIVACY_LEVEL_PUBLIC u1)
(define-constant PRIVACY_LEVEL_SELECTIVE u2)
(define-constant PRIVACY_LEVEL_ANONYMOUS u3)
(define-constant PRIVACY_LEVEL_ZERO_KNOWLEDGE u4)
(define-constant PRIVACY_LEVEL_MAXIMUM u5)

;; Data structures
(define-map verification-requests
    { request-id: (string-ascii 64) }
    {
        requester: principal,
        subject: principal,
        verification-type: (string-ascii 32),
        privacy-level: uint,
        required-attributes: (list 10 (string-ascii 32)),
        created-at: uint,
        expires-at: uint,
        is-approved: bool,
        is-completed: bool
    }
)

(define-map zero-knowledge-proofs
    { proof-id: (string-ascii 64) }
    {
        verification-request-id: (string-ascii 64),
        proof-hash: (buff 32),
        commitment-hash: (buff 32),
        witness-hash: (buff 32),
        prover: principal,
        verifier: principal,
        created-at: uint,
        is-valid: bool,
        verification-score: uint
    }
)

(define-map selective-disclosures
    { disclosure-id: (string-ascii 64) }
    {
        request-id: (string-ascii 64),
        disclosed-attributes: (list 10 (string-ascii 32)),
        attribute-hashes: (list 10 (buff 32)),
        disclosure-rules: (string-ascii 128),
        disclosed-by: principal,
        disclosed-to: principal,
        disclosed-at: uint,
        usage-count: uint,
        max-usage: uint
    }
)

(define-map verifier-registry
    { verifier: principal }
    {
        name: (string-ascii 64),
        trust-level: uint,
        verification-count: uint,
        is-authorized: bool,
        registered-at: uint,
        last-activity: uint
    }
)

(define-map privacy-preferences
    { user: principal }
    {
        default-privacy-level: uint,
        auto-approve-threshold: uint,
        max-disclosure-duration: uint,
        allowed-verifiers: (list 20 principal),
        blocked-verifiers: (list 10 principal)
    }
)

(define-map verification-sessions
    { session-id: (string-ascii 64) }
    {
        request-id: (string-ascii 64),
        session-key: (buff 32),
        participant-count: uint,
        session-state: (string-ascii 16),
        created-at: uint,
        expires-at: uint
    }
)

;; Authorization functions
(define-private (is-contract-owner (user principal))
    (is-eq user CONTRACT_OWNER)
)

(define-private (is-authorized-verifier (verifier principal))
    (match (map-get? verifier-registry { verifier: verifier })
        verifier-data (get is-authorized verifier-data)
        false
    )
)

(define-private (check-privacy-compliance (user principal) (privacy-level uint))
    (match (map-get? privacy-preferences { user: user })
        prefs (>= privacy-level (get default-privacy-level prefs))
        (>= privacy-level MIN_PRIVACY_LEVEL)
    )
)

;; Verifier management
(define-public (register-verifier (verifier principal) (name (string-ascii 64)) (trust-level uint))
    (begin
        (asserts! (is-contract-owner tx-sender) ERR_UNAUTHORIZED)
        (asserts! (is-none (map-get? verifier-registry { verifier: verifier })) ERR_VERIFICATION_EXISTS)
        (map-set verifier-registry
            { verifier: verifier }
            {
                name: name,
                trust-level: trust-level,
                verification-count: u0,
                is-authorized: true,
                registered-at: stacks-block-height,
                last-activity: stacks-block-height
            }
        )
        (ok true)
    )
)

(define-public (set-privacy-preferences
    (default-privacy-level uint)
    (auto-approve-threshold uint)
    (max-disclosure-duration uint)
    (allowed-verifiers (list 20 principal))
)
    (begin
        (asserts! (>= default-privacy-level MIN_PRIVACY_LEVEL) ERR_INSUFFICIENT_PRIVACY_LEVEL)
        (asserts! (<= default-privacy-level PRIVACY_LEVEL_MAXIMUM) ERR_INSUFFICIENT_PRIVACY_LEVEL)
        (map-set privacy-preferences
            { user: tx-sender }
            {
                default-privacy-level: default-privacy-level,
                auto-approve-threshold: auto-approve-threshold,
                max-disclosure-duration: max-disclosure-duration,
                allowed-verifiers: allowed-verifiers,
                blocked-verifiers: (list)
            }
        )
        (ok true)
    )
)

;; Verification request management
(define-public (create-verification-request
    (request-id (string-ascii 64))
    (subject principal)
    (verification-type (string-ascii 32))
    (privacy-level uint)
    (required-attributes (list 10 (string-ascii 32)))
    (validity-blocks uint)
)
    (let (
        (capped-validity (if (> validity-blocks MAX_VERIFICATION_VALIDITY_BLOCKS) MAX_VERIFICATION_VALIDITY_BLOCKS validity-blocks))
        (expires-at (+ stacks-block-height capped-validity))
    )
        (asserts! (is-authorized-verifier tx-sender) ERR_UNAUTHORIZED)
        (asserts! (check-privacy-compliance subject privacy-level) ERR_INSUFFICIENT_PRIVACY_LEVEL)
        (asserts! (is-none (map-get? verification-requests { request-id: request-id })) ERR_VERIFICATION_EXISTS)
        (asserts! (> validity-blocks u0) ERR_INVALID_DISCLOSURE_RULES)
        
        (map-set verification-requests
            { request-id: request-id }
            {
                requester: tx-sender,
                subject: subject,
                verification-type: verification-type,
                privacy-level: privacy-level,
                required-attributes: required-attributes,
                created-at: stacks-block-height,
                expires-at: expires-at,
                is-approved: false,
                is-completed: false
            }
        )
        (ok request-id)
    )
)

(define-public (approve-verification-request (request-id (string-ascii 64)))
    (match (map-get? verification-requests { request-id: request-id })
        request
        (begin
            (asserts! (is-eq tx-sender (get subject request)) ERR_UNAUTHORIZED)
            (asserts! (< stacks-block-height (get expires-at request)) ERR_VERIFICATION_EXPIRED)
            (asserts! (not (get is-completed request)) ERR_VERIFICATION_REVOKED)
            (map-set verification-requests
                { request-id: request-id }
                (merge request { is-approved: true })
            )
            (ok true)
        )
        ERR_VERIFICATION_NOT_FOUND
    )
)

;; Zero-knowledge proof functions
(define-public (submit-zk-proof
    (proof-id (string-ascii 64))
    (verification-request-id (string-ascii 64))
    (proof-hash (buff 32))
    (commitment-hash (buff 32))
    (witness-hash (buff 32))
)
    (match (map-get? verification-requests { request-id: verification-request-id })
        request
        (begin
            (asserts! (is-eq tx-sender (get subject request)) ERR_UNAUTHORIZED)
            (asserts! (get is-approved request) ERR_UNAUTHORIZED)
            (asserts! (< stacks-block-height (get expires-at request)) ERR_VERIFICATION_EXPIRED)
            (asserts! (>= (get privacy-level request) PRIVACY_LEVEL_ZERO_KNOWLEDGE) ERR_INSUFFICIENT_PRIVACY_LEVEL)
            (asserts! (is-none (map-get? zero-knowledge-proofs { proof-id: proof-id })) ERR_VERIFICATION_EXISTS)
            
            (map-set zero-knowledge-proofs
                { proof-id: proof-id }
                {
                    verification-request-id: verification-request-id,
                    proof-hash: proof-hash,
                    commitment-hash: commitment-hash,
                    witness-hash: witness-hash,
                    prover: tx-sender,
                    verifier: (get requester request),
                    created-at: stacks-block-height,
                    is-valid: true,
                    verification-score: u100
                }
            )
            (ok proof-id)
        )
        ERR_VERIFICATION_NOT_FOUND
    )
)

(define-public (verify-zk-proof
    (proof-id (string-ascii 64))
    (verification-params (buff 128))
)
    (match (map-get? zero-knowledge-proofs { proof-id: proof-id })
        proof
        (begin
            (asserts! (is-eq tx-sender (get verifier proof)) ERR_UNAUTHORIZED)
            ;; Simplified verification logic - in practice would involve cryptographic verification
            (let (
                (is-proof-valid (> (len verification-params) u0))
                (verification-score (if is-proof-valid u100 u0))
            )
                (map-set zero-knowledge-proofs
                    { proof-id: proof-id }
                    (merge proof {
                        is-valid: is-proof-valid,
                        verification-score: verification-score
                    })
                )
                
                ;; Update verifier stats
                (match (map-get? verifier-registry { verifier: tx-sender })
                    verifier-data
                    (map-set verifier-registry
                        { verifier: tx-sender }
                        (merge verifier-data {
                            verification-count: (+ (get verification-count verifier-data) u1),
                            last-activity: stacks-block-height
                        })
                    )
                    false
                )
                
                (ok is-proof-valid)
            )
        )
        ERR_VERIFICATION_NOT_FOUND
    )
)

;; Selective disclosure functions
(define-public (create-selective-disclosure
    (disclosure-id (string-ascii 64))
    (request-id (string-ascii 64))
    (disclosed-attributes (list 10 (string-ascii 32)))
    (attribute-hashes (list 10 (buff 32)))
    (disclosure-rules (string-ascii 128))
    (max-usage uint)
)
    (match (map-get? verification-requests { request-id: request-id })
        request
        (begin
            (asserts! (is-eq tx-sender (get subject request)) ERR_UNAUTHORIZED)
            (asserts! (get is-approved request) ERR_UNAUTHORIZED)
            (asserts! (< stacks-block-height (get expires-at request)) ERR_VERIFICATION_EXPIRED)
            (asserts! (>= (get privacy-level request) PRIVACY_LEVEL_SELECTIVE) ERR_INSUFFICIENT_PRIVACY_LEVEL)
            (asserts! (is-none (map-get? selective-disclosures { disclosure-id: disclosure-id })) ERR_VERIFICATION_EXISTS)
            (asserts! (<= (len disclosed-attributes) MAX_DISCLOSED_ATTRIBUTES) ERR_INVALID_DISCLOSURE_RULES)
            
            (map-set selective-disclosures
                { disclosure-id: disclosure-id }
                {
                    request-id: request-id,
                    disclosed-attributes: disclosed-attributes,
                    attribute-hashes: attribute-hashes,
                    disclosure-rules: disclosure-rules,
                    disclosed-by: tx-sender,
                    disclosed-to: (get requester request),
                    disclosed-at: stacks-block-height,
                    usage-count: u0,
                    max-usage: max-usage
                }
            )
            
            ;; Mark request as completed
            (map-set verification-requests
                { request-id: request-id }
                (merge request { is-completed: true })
            )
            
            (ok disclosure-id)
        )
        ERR_VERIFICATION_NOT_FOUND
    )
)

;; Read-only functions
(define-read-only (get-verification-request (request-id (string-ascii 64)))
    (map-get? verification-requests { request-id: request-id })
)

(define-read-only (get-zk-proof (proof-id (string-ascii 64)))
    (map-get? zero-knowledge-proofs { proof-id: proof-id })
)

(define-read-only (get-selective-disclosure (disclosure-id (string-ascii 64)))
    (map-get? selective-disclosures { disclosure-id: disclosure-id })
)

(define-read-only (get-verifier-info (verifier principal))
    (map-get? verifier-registry { verifier: verifier })
)

(define-read-only (get-privacy-preferences (user principal))
    (map-get? privacy-preferences { user: user })
)

(define-read-only (validate-privacy-level (user principal) (requested-level uint))
    (ok (check-privacy-compliance user requested-level))
)

(define-read-only (get-verification-status (request-id (string-ascii 64)))
    (match (map-get? verification-requests { request-id: request-id })
        request
        (ok {
            is-approved: (get is-approved request),
            is-completed: (get is-completed request),
            is-expired: (>= stacks-block-height (get expires-at request)),
            privacy-level: (get privacy-level request),
            requester: (get requester request)
        })
        ERR_VERIFICATION_NOT_FOUND
    )
)
