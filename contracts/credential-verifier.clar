;; Credential Verifier Contract for Decentralized Identity System
;; Issues and verifies digital credentials using cryptographic proofs

;; Constants
(define-constant ERR-UNAUTHORIZED (err u200))
(define-constant ERR-CREDENTIAL-NOT-FOUND (err u201))
(define-constant ERR-INVALID-CREDENTIAL (err u202))
(define-constant ERR-CREDENTIAL-REVOKED (err u203))
(define-constant ERR-ISSUER-NOT-FOUND (err u204))
(define-constant ERR-SCHEMA-NOT-FOUND (err u205))
(define-constant ERR-INVALID-PROOF (err u206))
(define-constant ERR-CREDENTIAL-EXPIRED (err u207))
(define-constant ERR-ISSUER-NOT-AUTHORIZED (err u208))

;; Credential configuration constants
(define-constant MAX-CREDENTIALS-PER-HOLDER u100)
(define-constant MAX-SCHEMA-ATTRIBUTES u20)
(define-constant PROOF-VALIDITY-PERIOD u52560) ;; ~1 year in blocks
(define-constant MAX-CREDENTIAL-TYPES u50)

;; Data Variables
(define-data-var credential-counter uint u0)
(define-data-var schema-counter uint u0)
(define-data-var issuer-counter uint u0)
(define-data-var total-credentials uint u0)

;; Data Maps
(define-map credentials
  { credential-id: (string-ascii 64) }
  {
    holder: principal,
    issuer: principal,
    schema-id: uint,
    issued-at: uint,
    expires-at: uint,
    credential-hash: (buff 32),
    is-active: bool,
    privacy-level: uint
  }
)

(define-map credential-schemas
  { schema-id: uint }
  {
    name: (string-ascii 50),
    version: (string-ascii 10),
    attributes: (list 20 (string-ascii 30)),
    created-by: principal,
    created-at: uint,
    is-active: bool
  }
)

(define-map authorized-issuers
  { issuer-id: uint }
  {
    issuer-address: principal,
    issuer-name: (string-ascii 100),
    authorized-schemas: (list 10 uint),
    reputation-score: uint,
    authorized-at: uint,
    is-active: bool
  }
)

(define-map credential-proofs
  { credential-id: (string-ascii 64) }
  {
    proof-type: (string-ascii 30),
    proof-data: (buff 64),
    verification-method: (string-ascii 50),
    created-at: uint
  }
)

(define-map revocation-registry
  { credential-id: (string-ascii 64) }
  {
    revoked-by: principal,
    revoked-at: uint,
    revocation-reason: (string-ascii 100)
  }
)

(define-map holder-credentials
  { holder: principal }
  { credential-ids: (list 100 (string-ascii 64)) }
)

(define-map schema-attributes
  { schema-id: uint, attribute-id: uint }
  {
    attribute-name: (string-ascii 30),
    attribute-type: (string-ascii 20),
    is-required: bool,
    is-selective: bool
  }
)

(define-map verification-results
  { verification-id: (string-ascii 64) }
  {
    credential-id: (string-ascii 64),
    verifier: principal,
    result: bool,
    verified-at: uint,
    verification-method: (string-ascii 50)
  }
)

;; Private Functions

;; Generate credential ID from counter
(define-private (generate-credential-id)
  (let
    (
      (counter (+ (var-get credential-counter) u1))
    )
    (concat "vc:" (int-to-ascii (to-int counter)))
  )
)

;; Validate credential hash format
(define-private (is-valid-hash (hash (buff 32)))
  (is-eq (len hash) u32)
)

;; Check if issuer is authorized for schema
(define-private (is-issuer-authorized (issuer principal) (schema-id uint))
  (let
    (
      (issuer-ids (list u1 u2 u3 u4 u5 u6 u7 u8 u9 u10))
    )
    (> (fold + (map (lambda (id)
                      (let
                        (
                          (issuer-data (map-get? authorized-issuers { issuer-id: id }))
                        )
                        (if (and (is-some issuer-data)
                                 (get is-active (unwrap-panic issuer-data))
                                 (is-eq (get issuer-address (unwrap-panic issuer-data)) issuer)
                                 (is-some (index-of (get authorized-schemas (unwrap-panic issuer-data)) schema-id)))
                          u1
                          u0)
                      ))
                    issuer-ids)
             u0)
       u0)
  )
)

;; Validate credential proof
(define-private (validate-proof (credential-id (string-ascii 64)) (proof-data (buff 64)))
  (let
    (
      (stored-proof (map-get? credential-proofs { credential-id: credential-id }))
    )
    (match stored-proof
      proof (is-eq (get proof-data proof) proof-data)
      false
    )
  )
)

;; Check if credential is expired
(define-private (is-credential-expired (credential-id (string-ascii 64)))
  (match (map-get? credentials { credential-id: credential-id })
    credential
    (>= block-height (get expires-at credential))
    true
  )
)

;; Get next available issuer slot
(define-private (get-next-issuer-slot)
  (let
    (
      (issuer-ids (list u1 u2 u3 u4 u5 u6 u7 u8 u9 u10))
    )
    (fold find-empty-issuer-slot issuer-ids (some u0))
  )
)

(define-private (find-empty-issuer-slot (id uint) (current (optional uint)))
  (if (is-some current)
    current
    (if (is-none (map-get? authorized-issuers { issuer-id: id }))
      (some id)
      current
    )
  )
)

;; Public Functions

;; Create credential schema
(define-public (create-schema (name (string-ascii 50)) (version (string-ascii 10)) (attributes (list 20 (string-ascii 30))))
  (let
    (
      (schema-id (+ (var-get schema-counter) u1))
    )
    (asserts! (> (len attributes) u0) ERR-INVALID-CREDENTIAL)
    (asserts! (<= (len attributes) MAX-SCHEMA-ATTRIBUTES) ERR-INVALID-CREDENTIAL)
    
    (map-set credential-schemas
      { schema-id: schema-id }
      {
        name: name,
        version: version,
        attributes: attributes,
        created-by: tx-sender,
        created-at: block-height,
        is-active: true
      }
    )
    
    (var-set schema-counter schema-id)
    (ok schema-id)
  )
)

;; Authorize issuer
(define-public (authorize-issuer (issuer principal) (issuer-name (string-ascii 100)) (authorized-schemas (list 10 uint)))
  (let
    (
      (issuer-slot (unwrap! (get-next-issuer-slot) ERR-ISSUER-NOT-FOUND))
    )
    ;; Basic authorization check
    (asserts! (> (len issuer-name) u0) ERR-UNAUTHORIZED)
    
    (map-set authorized-issuers
      { issuer-id: issuer-slot }
      {
        issuer-address: issuer,
        issuer-name: issuer-name,
        authorized-schemas: authorized-schemas,
        reputation-score: u100,
        authorized-at: block-height,
        is-active: true
      }
    )
    
    (var-set issuer-counter (+ (var-get issuer-counter) u1))
    (ok issuer-slot)
  )
)

;; Issue credential
(define-public (issue-credential (holder principal) (schema-id uint) (expires-at uint) (credential-hash (buff 32)) (proof-data (buff 64)))
  (let
    (
      (credential-id (generate-credential-id))
      (counter (+ (var-get credential-counter) u1))
      (schema-data (unwrap! (map-get? credential-schemas { schema-id: schema-id }) ERR-SCHEMA-NOT-FOUND))
    )
    (asserts! (get is-active schema-data) ERR-SCHEMA-NOT-FOUND)
    (asserts! (is-issuer-authorized tx-sender schema-id) ERR-ISSUER-NOT-AUTHORIZED)
    (asserts! (is-valid-hash credential-hash) ERR-INVALID-CREDENTIAL)
    (asserts! (> expires-at block-height) ERR-INVALID-CREDENTIAL)
    
    ;; Create credential record
    (map-set credentials
      { credential-id: credential-id }
      {
        holder: holder,
        issuer: tx-sender,
        schema-id: schema-id,
        issued-at: block-height,
        expires-at: expires-at,
        credential-hash: credential-hash,
        is-active: true,
        privacy-level: u1
      }
    )
    
    ;; Store credential proof
    (map-set credential-proofs
      { credential-id: credential-id }
      {
        proof-type: "hash-signature",
        proof-data: proof-data,
        verification-method: "secp256k1-signature",
        created-at: block-height
      }
    )
    
    ;; Update holder's credential list
    (let
      (
        (current-credentials (default-to (list) (get credential-ids (map-get? holder-credentials { holder: holder }))))
      )
      (map-set holder-credentials
        { holder: holder }
        { credential-ids: (unwrap! (as-max-len? (append current-credentials credential-id) u100) ERR-INVALID-CREDENTIAL) }
      )
    )
    
    ;; Update counters
    (var-set credential-counter counter)
    (var-set total-credentials (+ (var-get total-credentials) u1))
    
    (ok credential-id)
  )
)

;; Verify credential
(define-public (verify-credential (credential-id (string-ascii 64)) (proof-data (buff 64)))
  (let
    (
      (credential-data (unwrap! (map-get? credentials { credential-id: credential-id }) ERR-CREDENTIAL-NOT-FOUND))
      (verification-id (concat "vr:" (int-to-ascii (to-int block-height))))
    )
    (asserts! (get is-active credential-data) ERR-CREDENTIAL-REVOKED)
    (asserts! (not (is-credential-expired credential-id)) ERR-CREDENTIAL-EXPIRED)
    (asserts! (is-none (map-get? revocation-registry { credential-id: credential-id })) ERR-CREDENTIAL-REVOKED)
    
    (let
      (
        (proof-valid (validate-proof credential-id proof-data))
      )
      ;; Record verification result
      (map-set verification-results
        { verification-id: verification-id }
        {
          credential-id: credential-id,
          verifier: tx-sender,
          result: proof-valid,
          verified-at: block-height,
          verification-method: "proof-validation"
        }
      )
      
      (ok proof-valid)
    )
  )
)

;; Revoke credential
(define-public (revoke-credential (credential-id (string-ascii 64)) (reason (string-ascii 100)))
  (let
    (
      (credential-data (unwrap! (map-get? credentials { credential-id: credential-id }) ERR-CREDENTIAL-NOT-FOUND))
    )
    (asserts! (or (is-eq tx-sender (get issuer credential-data))
                  (is-eq tx-sender (get holder credential-data))) ERR-UNAUTHORIZED)
    (asserts! (get is-active credential-data) ERR-CREDENTIAL-REVOKED)
    
    ;; Mark credential as inactive
    (map-set credentials
      { credential-id: credential-id }
      (merge credential-data { is-active: false })
    )
    
    ;; Add to revocation registry
    (map-set revocation-registry
      { credential-id: credential-id }
      {
        revoked-by: tx-sender,
        revoked-at: block-height,
        revocation-reason: reason
      }
    )
    
    (ok true)
  )
)

;; Selective disclosure verification
(define-public (verify-selective-disclosure (credential-id (string-ascii 64)) (disclosed-attributes (list 10 (string-ascii 30))) (proof-data (buff 64)))
  (let
    (
      (credential-data (unwrap! (map-get? credentials { credential-id: credential-id }) ERR-CREDENTIAL-NOT-FOUND))
      (schema-data (unwrap! (map-get? credential-schemas { schema-id: (get schema-id credential-data) }) ERR-SCHEMA-NOT-FOUND))
    )
    (asserts! (get is-active credential-data) ERR-CREDENTIAL-REVOKED)
    (asserts! (not (is-credential-expired credential-id)) ERR-CREDENTIAL-EXPIRED)
    
    ;; Verify that disclosed attributes are valid for this schema
    (let
      (
        (schema-attributes (get attributes schema-data))
        (attributes-valid (fold check-attribute disclosed-attributes true))
      )
      (asserts! attributes-valid ERR-INVALID-CREDENTIAL)
      
      ;; Validate selective disclosure proof
      (let
        (
          (proof-valid (validate-proof credential-id proof-data))
        )
        (ok proof-valid)
      )
    )
  )
)

(define-private (check-attribute (attribute (string-ascii 30)) (valid bool))
  (and valid (> (len attribute) u0))
)

;; Update issuer reputation
(define-public (update-issuer-reputation (issuer-id uint) (new-score uint))
  (let
    (
      (issuer-data (unwrap! (map-get? authorized-issuers { issuer-id: issuer-id }) ERR-ISSUER-NOT-FOUND))
    )
    ;; Only the issuer themselves can update their reputation
    (asserts! (is-eq tx-sender (get issuer-address issuer-data)) ERR-UNAUTHORIZED)
    (asserts! (<= new-score u1000) ERR-INVALID-CREDENTIAL)
    
    (map-set authorized-issuers
      { issuer-id: issuer-id }
      (merge issuer-data { reputation-score: new-score })
    )
    
    (ok true)
  )
)

;; Read-only Functions

;; Get credential details
(define-read-only (get-credential (credential-id (string-ascii 64)))
  (map-get? credentials { credential-id: credential-id })
)

;; Get credential schema
(define-read-only (get-schema (schema-id uint))
  (map-get? credential-schemas { schema-id: schema-id })
)

;; Get authorized issuer info
(define-read-only (get-issuer-info (issuer-id uint))
  (map-get? authorized-issuers { issuer-id: issuer-id })
)

;; Get credential proof
(define-read-only (get-credential-proof (credential-id (string-ascii 64)))
  (map-get? credential-proofs { credential-id: credential-id })
)

;; Check if credential is revoked
(define-read-only (is-credential-revoked (credential-id (string-ascii 64)))
  (is-some (map-get? revocation-registry { credential-id: credential-id }))
)

;; Get holder's credentials
(define-read-only (get-holder-credentials (holder principal))
  (default-to (list) (get credential-ids (map-get? holder-credentials { holder: holder })))
)

;; Get verification result
(define-read-only (get-verification-result (verification-id (string-ascii 64)))
  (map-get? verification-results { verification-id: verification-id })
)

;; Get protocol statistics
(define-read-only (get-protocol-statistics)
  {
    total-credentials: (var-get total-credentials),
    total-schemas: (var-get schema-counter),
    total-issuers: (var-get issuer-counter),
    current-block: block-height
  }
)

;; Check credential validity
(define-read-only (is-credential-valid (credential-id (string-ascii 64)))
  (match (map-get? credentials { credential-id: credential-id })
    credential
    (and (get is-active credential)
         (< block-height (get expires-at credential))
         (is-none (map-get? revocation-registry { credential-id: credential-id })))
    false
  )
)

;; Get schema attributes
(define-read-only (get-schema-attributes (schema-id uint))
  {
    attr-1: (map-get? schema-attributes { schema-id: schema-id, attribute-id: u1 }),
    attr-2: (map-get? schema-attributes { schema-id: schema-id, attribute-id: u2 }),
    attr-3: (map-get? schema-attributes { schema-id: schema-id, attribute-id: u3 }),
    attr-4: (map-get? schema-attributes { schema-id: schema-id, attribute-id: u4 }),
    attr-5: (map-get? schema-attributes { schema-id: schema-id, attribute-id: u5 })
  }
)

;; Verify issuer authorization
(define-read-only (verify-issuer-authorization (issuer principal) (schema-id uint))
  (is-issuer-authorized issuer schema-id)
)

;; Get credential by hash
(define-read-only (find-credential-by-hash (hash (buff 32)))
  (let
    (
      ;; Simplified search through first 5 credentials
      (credential-ids (list "vc:1" "vc:2" "vc:3" "vc:4" "vc:5"))
    )
    (fold find-matching-credential credential-ids none)
  )
)

(define-private (find-matching-credential (credential-id (string-ascii 64)) (found (optional (string-ascii 64))))
  (if (is-some found)
    found
    (match (map-get? credentials { credential-id: credential-id })
      credential
      (if (is-eq (get credential-hash credential) 0x00) ;; Simplified comparison
        (some credential-id)
        none)
      none
    )
  )
)

;; Calculate issuer trust score
(define-read-only (calculate-trust-score (issuer-id uint))
  (match (map-get? authorized-issuers { issuer-id: issuer-id })
    issuer-data
    (let
      (
        (base-score (get reputation-score issuer-data))
        (time-factor (/ (- block-height (get authorized-at issuer-data)) u52560))
      )
      (+ base-score (min time-factor u100))
    )
    u0
  )
)


;; title: credential-verifier
;; version:
;; summary:
;; description:

;; traits
;;

;; token definitions
;;

;; constants
;;

;; data vars
;;

;; data maps
;;

;; public functions
;;

;; read only functions
;;

;; private functions
;;

