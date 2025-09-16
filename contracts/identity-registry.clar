;; Identity Registry Contract for Decentralized Identity System
;; Manages decentralized identifiers (DIDs), public key materials, and identity recovery

;; Constants
(define-constant ERR-UNAUTHORIZED (err u100))
(define-constant ERR-DID-NOT-FOUND (err u101))
(define-constant ERR-DID-ALREADY-EXISTS (err u102))
(define-constant ERR-INVALID-PUBKEY (err u103))
(define-constant ERR-RECOVERY-NOT-FOUND (err u104))
(define-constant ERR-INVALID-RECOVERY (err u105))
(define-constant ERR-INSUFFICIENT-GUARDIANS (err u106))
(define-constant ERR-INVALID-GUARDIAN (err u107))
(define-constant ERR-RECOVERY-ALREADY-ACTIVE (err u108))

;; DID configuration constants
(define-constant MIN-GUARDIANS u3)
(define-constant RECOVERY-DELAY u144) ;; ~24 hours in blocks
(define-constant MAX-SERVICE-ENDPOINTS u10)
(define-constant MAX-PUBLIC-KEYS u5)

;; Data Variables
(define-data-var did-counter uint u0)
(define-data-var total-identities uint u0)

;; Data Maps
(define-map dids
  { did-id: (string-ascii 64) }
  {
    owner: principal,
    created-at: uint,
    updated-at: uint,
    is-active: bool,
    recovery-method: (string-ascii 20)
  }
)

(define-map public-keys
  { did-id: (string-ascii 64), key-id: uint }
  {
    key-data: (buff 33),
    key-type: (string-ascii 20),
    purpose: (string-ascii 30),
    created-at: uint,
    is-active: bool
  }
)

(define-map service-endpoints
  { did-id: (string-ascii 64), service-id: uint }
  {
    service-type: (string-ascii 50),
    endpoint-url: (string-ascii 200),
    created-at: uint,
    is-active: bool
  }
)

(define-map identity-metadata
  { did-id: (string-ascii 64) }
  {
    document-hash: (buff 32),
    version: uint,
    privacy-level: uint,
    last-updated: uint
  }
)

(define-map recovery-guardians
  { did-id: (string-ascii 64), guardian-id: uint }
  {
    guardian-address: principal,
    added-at: uint,
    is-active: bool
  }
)

(define-map active-recoveries
  { did-id: (string-ascii 64) }
  {
    new-owner: principal,
    initiated-by: principal,
    initiated-at: uint,
    guardian-votes: uint,
    required-votes: uint,
    is-executed: bool
  }
)

(define-map guardian-votes
  { recovery-id: (string-ascii 64), guardian: principal }
  { voted: bool, voted-at: uint }
)

;; Private Functions

;; Generate DID string from counter
(define-private (generate-did-id)
  (let
    (
      (counter (+ (var-get did-counter) u1))
    )
    (concat "did:stacks:" (int-to-ascii (to-int counter)))
  )
)

;; Validate public key format
(define-private (is-valid-pubkey (pubkey (buff 33)))
  (is-eq (len pubkey) u33)
)

;; Count active guardians for a DID
(define-private (count-active-guardians (did-id (string-ascii 64)))
  (let
    (
      (guardian-ids (list u1 u2 u3 u4 u5 u6 u7 u8 u9 u10))
    )
    (fold + (map (lambda (id) 
                   (if (default-to false 
                                 (get is-active 
                                      (map-get? recovery-guardians 
                                               { did-id: did-id, guardian-id: id })))
                       u1 
                       u0)) 
                 guardian-ids) 
          u0)
  )
)

;; Check if address is a guardian
(define-private (is-guardian (did-id (string-ascii 64)) (guardian principal))
  (let
    (
      (guardian-ids (list u1 u2 u3 u4 u5 u6 u7 u8 u9 u10))
    )
    (> (fold + (map (lambda (id)
                      (let 
                        (
                          (guardian-data (map-get? recovery-guardians 
                                                   { did-id: did-id, guardian-id: id }))
                        )
                        (if (and (is-some guardian-data)
                                 (get is-active (unwrap-panic guardian-data))
                                 (is-eq (get guardian-address (unwrap-panic guardian-data)) guardian))
                          u1
                          u0)
                      ))
                    guardian-ids)
             u0)
       u0)
  )
)

;; Get next available guardian slot
(define-private (get-next-guardian-slot (did-id (string-ascii 64)))
  (let
    (
      (guardian-ids (list u1 u2 u3 u4 u5 u6 u7 u8 u9 u10))
    )
    (fold find-empty-slot guardian-ids (some u0))
  )
)

(define-private (find-empty-slot (id uint) (current (optional uint)))
  (if (is-some current)
    current
    (if (is-none (map-get? recovery-guardians { did-id: "", guardian-id: id }))
      (some id)
      current
    )
  )
)

;; Public Functions

;; Create a new DID
(define-public (create-did (pubkey (buff 33)) (recovery-method (string-ascii 20)))
  (let
    (
      (did-id (generate-did-id))
      (counter (+ (var-get did-counter) u1))
    )
    (asserts! (is-valid-pubkey pubkey) ERR-INVALID-PUBKEY)
    (asserts! (is-none (map-get? dids { did-id: did-id })) ERR-DID-ALREADY-EXISTS)
    
    ;; Create DID record
    (map-set dids
      { did-id: did-id }
      {
        owner: tx-sender,
        created-at: block-height,
        updated-at: block-height,
        is-active: true,
        recovery-method: recovery-method
      }
    )
    
    ;; Add primary public key
    (map-set public-keys
      { did-id: did-id, key-id: u1 }
      {
        key-data: pubkey,
        key-type: "secp256k1",
        purpose: "authentication",
        created-at: block-height,
        is-active: true
      }
    )
    
    ;; Initialize metadata
    (map-set identity-metadata
      { did-id: did-id }
      {
        document-hash: (hash160 pubkey),
        version: u1,
        privacy-level: u1,
        last-updated: block-height
      }
    )
    
    ;; Update counters
    (var-set did-counter counter)
    (var-set total-identities (+ (var-get total-identities) u1))
    
    (ok did-id)
  )
)

;; Add public key to DID
(define-public (add-public-key (did-id (string-ascii 64)) (key-id uint) (pubkey (buff 33)) (key-type (string-ascii 20)) (purpose (string-ascii 30)))
  (let
    (
      (did-data (unwrap! (map-get? dids { did-id: did-id }) ERR-DID-NOT-FOUND))
    )
    (asserts! (is-eq tx-sender (get owner did-data)) ERR-UNAUTHORIZED)
    (asserts! (get is-active did-data) ERR-DID-NOT-FOUND)
    (asserts! (is-valid-pubkey pubkey) ERR-INVALID-PUBKEY)
    (asserts! (<= key-id MAX-PUBLIC-KEYS) ERR-INVALID-PUBKEY)
    
    (map-set public-keys
      { did-id: did-id, key-id: key-id }
      {
        key-data: pubkey,
        key-type: key-type,
        purpose: purpose,
        created-at: block-height,
        is-active: true
      }
    )
    
    ;; Update DID metadata
    (map-set dids
      { did-id: did-id }
      (merge did-data { updated-at: block-height })
    )
    
    (ok true)
  )
)

;; Add service endpoint
(define-public (add-service-endpoint (did-id (string-ascii 64)) (service-id uint) (service-type (string-ascii 50)) (endpoint-url (string-ascii 200)))
  (let
    (
      (did-data (unwrap! (map-get? dids { did-id: did-id }) ERR-DID-NOT-FOUND))
    )
    (asserts! (is-eq tx-sender (get owner did-data)) ERR-UNAUTHORIZED)
    (asserts! (get is-active did-data) ERR-DID-NOT-FOUND)
    (asserts! (<= service-id MAX-SERVICE-ENDPOINTS) ERR-INVALID-PUBKEY)
    
    (map-set service-endpoints
      { did-id: did-id, service-id: service-id }
      {
        service-type: service-type,
        endpoint-url: endpoint-url,
        created-at: block-height,
        is-active: true
      }
    )
    
    ;; Update DID metadata
    (map-set dids
      { did-id: did-id }
      (merge did-data { updated-at: block-height })
    )
    
    (ok true)
  )
)

;; Add recovery guardian
(define-public (add-recovery-guardian (did-id (string-ascii 64)) (guardian principal))
  (let
    (
      (did-data (unwrap! (map-get? dids { did-id: did-id }) ERR-DID-NOT-FOUND))
      (guardian-slot (unwrap! (get-next-guardian-slot did-id) ERR-INSUFFICIENT-GUARDIANS))
    )
    (asserts! (is-eq tx-sender (get owner did-data)) ERR-UNAUTHORIZED)
    (asserts! (get is-active did-data) ERR-DID-NOT-FOUND)
    (asserts! (not (is-eq guardian tx-sender)) ERR-INVALID-GUARDIAN)
    (asserts! (not (is-guardian did-id guardian)) ERR-INVALID-GUARDIAN)
    
    (map-set recovery-guardians
      { did-id: did-id, guardian-id: guardian-slot }
      {
        guardian-address: guardian,
        added-at: block-height,
        is-active: true
      }
    )
    
    (ok true)
  )
)

;; Initiate recovery process
(define-public (initiate-recovery (did-id (string-ascii 64)) (new-owner principal))
  (let
    (
      (did-data (unwrap! (map-get? dids { did-id: did-id }) ERR-DID-NOT-FOUND))
      (active-guardian-count (count-active-guardians did-id))
    )
    (asserts! (get is-active did-data) ERR-DID-NOT-FOUND)
    (asserts! (is-guardian did-id tx-sender) ERR-UNAUTHORIZED)
    (asserts! (>= active-guardian-count MIN-GUARDIANS) ERR-INSUFFICIENT-GUARDIANS)
    (asserts! (is-none (map-get? active-recoveries { did-id: did-id })) ERR-RECOVERY-ALREADY-ACTIVE)
    
    (map-set active-recoveries
      { did-id: did-id }
      {
        new-owner: new-owner,
        initiated-by: tx-sender,
        initiated-at: block-height,
        guardian-votes: u1,
        required-votes: (/ (+ active-guardian-count u1) u2),
        is-executed: false
      }
    )
    
    ;; Record initiator's vote
    (map-set guardian-votes
      { recovery-id: did-id, guardian: tx-sender }
      { voted: true, voted-at: block-height }
    )
    
    (ok true)
  )
)

;; Vote on recovery
(define-public (vote-recovery (did-id (string-ascii 64)))
  (let
    (
      (recovery-data (unwrap! (map-get? active-recoveries { did-id: did-id }) ERR-RECOVERY-NOT-FOUND))
      (existing-vote (map-get? guardian-votes { recovery-id: did-id, guardian: tx-sender }))
    )
    (asserts! (is-guardian did-id tx-sender) ERR-UNAUTHORIZED)
    (asserts! (not (get is-executed recovery-data)) ERR-RECOVERY-NOT-FOUND)
    (asserts! (is-none existing-vote) ERR-INVALID-RECOVERY)
    
    ;; Record vote
    (map-set guardian-votes
      { recovery-id: did-id, guardian: tx-sender }
      { voted: true, voted-at: block-height }
    )
    
    ;; Update vote count
    (map-set active-recoveries
      { did-id: did-id }
      (merge recovery-data { guardian-votes: (+ (get guardian-votes recovery-data) u1) })
    )
    
    (ok true)
  )
)

;; Execute recovery after sufficient votes
(define-public (execute-recovery (did-id (string-ascii 64)))
  (let
    (
      (recovery-data (unwrap! (map-get? active-recoveries { did-id: did-id }) ERR-RECOVERY-NOT-FOUND))
      (did-data (unwrap! (map-get? dids { did-id: did-id }) ERR-DID-NOT-FOUND))
    )
    (asserts! (not (get is-executed recovery-data)) ERR-RECOVERY-NOT-FOUND)
    (asserts! (>= (get guardian-votes recovery-data) (get required-votes recovery-data)) ERR-INSUFFICIENT-GUARDIANS)
    (asserts! (>= (- block-height (get initiated-at recovery-data)) RECOVERY-DELAY) ERR-INVALID-RECOVERY)
    
    ;; Transfer ownership
    (map-set dids
      { did-id: did-id }
      (merge did-data { 
        owner: (get new-owner recovery-data),
        updated-at: block-height 
      })
    )
    
    ;; Mark recovery as executed
    (map-set active-recoveries
      { did-id: did-id }
      (merge recovery-data { is-executed: true })
    )
    
    (ok true)
  )
)

;; Deactivate DID
(define-public (deactivate-did (did-id (string-ascii 64)))
  (let
    (
      (did-data (unwrap! (map-get? dids { did-id: did-id }) ERR-DID-NOT-FOUND))
    )
    (asserts! (is-eq tx-sender (get owner did-data)) ERR-UNAUTHORIZED)
    (asserts! (get is-active did-data) ERR-DID-NOT-FOUND)
    
    (map-set dids
      { did-id: did-id }
      (merge did-data { 
        is-active: false,
        updated-at: block-height 
      })
    )
    
    (ok true)
  )
)

;; Read-only Functions

;; Resolve DID to document
(define-read-only (resolve-did (did-id (string-ascii 64)))
  (map-get? dids { did-id: did-id })
)

;; Get public key by ID
(define-read-only (get-public-key (did-id (string-ascii 64)) (key-id uint))
  (map-get? public-keys { did-id: did-id, key-id: key-id })
)

;; Get service endpoint by ID
(define-read-only (get-service-endpoint (did-id (string-ascii 64)) (service-id uint))
  (map-get? service-endpoints { did-id: did-id, service-id: service-id })
)

;; Get identity metadata
(define-read-only (get-identity-metadata (did-id (string-ascii 64)))
  (map-get? identity-metadata { did-id: did-id })
)

;; Get recovery guardian by slot
(define-read-only (get-recovery-guardian (did-id (string-ascii 64)) (guardian-id uint))
  (map-get? recovery-guardians { did-id: did-id, guardian-id: guardian-id })
)

;; Get active recovery status
(define-read-only (get-recovery-status (did-id (string-ascii 64)))
  (map-get? active-recoveries { did-id: did-id })
)

;; Check if DID exists and is active
(define-read-only (is-did-active (did-id (string-ascii 64)))
  (match (map-get? dids { did-id: did-id })
    did-data (get is-active did-data)
    false
  )
)

;; Get protocol statistics
(define-read-only (get-protocol-stats)
  {
    total-identities: (var-get total-identities),
    did-counter: (var-get did-counter),
    current-block: block-height
  }
)

;; Verify DID ownership
(define-read-only (verify-did-ownership (did-id (string-ascii 64)) (claimed-owner principal))
  (match (map-get? dids { did-id: did-id })
    did-data (and (get is-active did-data) 
                  (is-eq (get owner did-data) claimed-owner))
    false
  )
)

;; Get all public keys for a DID (simplified - returns first 5)
(define-read-only (get-all-public-keys (did-id (string-ascii 64)))
  {
    key-1: (map-get? public-keys { did-id: did-id, key-id: u1 }),
    key-2: (map-get? public-keys { did-id: did-id, key-id: u2 }),
    key-3: (map-get? public-keys { did-id: did-id, key-id: u3 }),
    key-4: (map-get? public-keys { did-id: did-id, key-id: u4 }),
    key-5: (map-get? public-keys { did-id: did-id, key-id: u5 })
  }
)

;; Get DID document hash for verification
(define-read-only (get-document-hash (did-id (string-ascii 64)))
  (match (map-get? identity-metadata { did-id: did-id })
    metadata (get document-hash metadata)
    0x00
  )
)


;; title: identity-registry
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

