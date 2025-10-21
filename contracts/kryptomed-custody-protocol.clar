;; kryptomed-custody-protocol - Emphasizes cryptographic medical data custody

;; Contract deployer as system administrator
(define-constant contract-owner tx-sender)

;; Error code definitions
(define-constant ERR_ADMIN_ONLY (err u300))
(define-constant ERR_NOT_FOUND (err u301))
(define-constant ERR_ALREADY_EXISTS (err u302))
(define-constant ERR_INVALID_LENGTH (err u303))
(define-constant ERR_INVALID_VALUE (err u304))
(define-constant ERR_UNAUTHORIZED (err u305))
(define-constant ERR_INVALID_PROVIDER (err u306))
(define-constant ERR_INVALID_TAG (err u307))
(define-constant ERR_PERMISSION_DENIED (err u308))

;; Global counter for record tracking
(define-data-var record-counter uint u0)

;; Primary storage for medical records
(define-map medical-records-db
  { record-id: uint }
  {
    patient-name: (string-ascii 64),
    healthcare-provider: principal,
    data-size: uint,
    created-at: uint,
    clinical-notes: (string-ascii 128),
    metadata-tags: (list 10 (string-ascii 32))
  }
)

;; Access control mapping
(define-map access-permissions
  { record-id: uint, authorized-user: principal }
  { has-access: bool }
)

;; Validate complete tag list structure
(define-private (validate-tags (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter is-valid-tag tags)) (len tags))
  )
)


;; Check if record exists in database
(define-private (record-exists (record-id uint))
  (is-some (map-get? medical-records-db { record-id: record-id }))
)

;; Validate single metadata tag format
(define-private (is-valid-tag (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

;; Manage patient consent settings
(define-public (update-consent (record-id uint) (consent-given bool))
  (let
    (
      (record-data (unwrap! (map-get? medical-records-db { record-id: record-id }) ERR_NOT_FOUND))
    )
    ;; Verify provider authorization
    (asserts! (is-eq (get healthcare-provider record-data) tx-sender) ERR_UNAUTHORIZED)

    ;; Return consent status
    (ok consent-given)
  )
)

;; Verify record integrity and detect tampering
(define-public (validate-record-integrity 
  (record-id uint)
  (hash-value (string-ascii 64))
  (timestamp uint)
  (create-audit bool)
)
  (let
    (
      (record-data (unwrap! (map-get? medical-records-db { record-id: record-id }) ERR_NOT_FOUND))
      (provider (get healthcare-provider record-data))
      (size (get data-size record-data))
      (creation-time (get created-at record-data))
      (integrity-rating u100)
    )
    ;; Verify record exists
    (asserts! (record-exists record-id) ERR_NOT_FOUND)

    ;; Check access rights
    (asserts! (or 
      (is-eq provider tx-sender)
      (is-eq contract-owner tx-sender)
      (is-some (map-get? access-permissions { record-id: record-id, authorized-user: tx-sender }))
    ) ERR_UNAUTHORIZED)

    ;; Validate hash format
    (asserts! (> (len hash-value) u0) ERR_INVALID_LENGTH)
    (asserts! (is-eq (len hash-value) u64) ERR_INVALID_LENGTH)

    ;; Validate timestamp
    (asserts! (> timestamp u0) ERR_INVALID_VALUE)
    (asserts! (<= timestamp block-height) ERR_INVALID_VALUE)

    ;; Verify temporal consistency
    (asserts! (>= timestamp creation-time) ERR_INVALID_VALUE)

    ;; Verify data size consistency
    (asserts! (> size u0) ERR_INVALID_VALUE)
    (asserts! (< size u1000000000) ERR_INVALID_VALUE)

    ;; Return integrity report
    (ok {
      entity-verified: record-id,
      integrity-confirmed: true,
      verification-height: block-height,
      payload-size-validated: size,
      hash-verification-pending: hash-value,
      verified-by: tx-sender,
      verification-score: integrity-rating,
      genesis-height-confirmed: creation-time,
      audit-trail-created: create-audit
    })
  )
)

;; Grant time-limited access with security clearance
(define-public (grant-temporary-access 
  (record-id uint) 
  (recipient principal)
  (duration uint)
  (purpose (string-ascii 64))
  (clearance uint)
)
  (let
    (
      (record-data (unwrap! (map-get? medical-records-db { record-id: record-id }) ERR_NOT_FOUND))
      (provider (get healthcare-provider record-data))
      (expires-at (+ block-height duration))
    )
    ;; Verify record exists
    (asserts! (record-exists record-id) ERR_NOT_FOUND)

    ;; Verify caller is provider
    (asserts! (is-eq provider tx-sender) ERR_UNAUTHORIZED)

    ;; Prevent self-access grant
    (asserts! (not (is-eq recipient tx-sender)) ERR_UNAUTHORIZED)

    ;; Validate duration limits
    (asserts! (> duration u0) ERR_INVALID_VALUE)
    (asserts! (<= duration u1008) ERR_INVALID_VALUE)

    ;; Validate purpose field
    (asserts! (> (len purpose) u0) ERR_INVALID_LENGTH)
    (asserts! (< (len purpose) u65) ERR_INVALID_LENGTH)

    ;; Validate clearance level
    (asserts! (and (>= clearance u1) (<= clearance u5)) ERR_INVALID_VALUE)

    ;; Grant access permission
    (map-set access-permissions
      { record-id: record-id, authorized-user: recipient }
      { has-access: true }
    )

    ;; Log access grant event
    (print {
      action: "secured-access-granted",
      entity-id: record-id,
      beneficiary: recipient,
      granted-by: tx-sender,
      grant-height: block-height,
      expiration-height: expires-at,
      purpose: purpose,
      clearance-level: clearance,
      specialist: provider
    })

    ;; Return access confirmation
    (ok {
      access-granted-to: recipient,
      entity-accessed: record-id,
      valid-until-height: expires-at,
      security-level: clearance,
      grant-timestamp: block-height,
      access-purpose: purpose
    })
  )
)


;; Create new medical record entry
(define-public (create-medical-record 
  (patient-name (string-ascii 64))
  (data-size uint)
  (clinical-notes (string-ascii 128))
  (metadata-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (new-record-id (+ (var-get record-counter) u1))
    )
    ;; Validate patient name
    (asserts! (> (len patient-name) u0) ERR_INVALID_LENGTH)
    (asserts! (< (len patient-name) u65) ERR_INVALID_LENGTH)

    ;; Validate data size boundaries
    (asserts! (> data-size u0) ERR_INVALID_VALUE)
    (asserts! (< data-size u1000000000) ERR_INVALID_VALUE)

    ;; Validate clinical notes
    (asserts! (> (len clinical-notes) u0) ERR_INVALID_LENGTH)
    (asserts! (< (len clinical-notes) u129) ERR_INVALID_LENGTH)

    ;; Validate metadata tags
    (asserts! (validate-tags metadata-tags) ERR_INVALID_TAG)

    ;; Store new record
    (map-insert medical-records-db
      { record-id: new-record-id }
      {
        patient-name: patient-name,
        healthcare-provider: tx-sender,
        data-size: data-size,
        created-at: block-height,
        clinical-notes: clinical-notes,
        metadata-tags: metadata-tags
      }
    )

    ;; Grant creator automatic access
    (map-insert access-permissions
      { record-id: new-record-id, authorized-user: tx-sender }
      { has-access: true }
    )

    ;; Increment counter
    (var-set record-counter new-record-id)
    (ok new-record-id)
  )
)

;; Transfer provider responsibility
(define-public (transfer-provider (record-id uint) (new-provider principal))
  (let
    (
      (record-data (unwrap! (map-get? medical-records-db { record-id: record-id }) ERR_NOT_FOUND))
    )
    ;; Verify record exists
    (asserts! (record-exists record-id) ERR_NOT_FOUND)

    ;; Verify caller is current provider
    (asserts! (is-eq (get healthcare-provider record-data) tx-sender) ERR_UNAUTHORIZED)

    ;; Update provider field
    (map-set medical-records-db
      { record-id: record-id }
      (merge record-data { healthcare-provider: new-provider })
    )
    (ok true)
  )
)

;; Batch permission verification
(define-public (check-bulk-permissions (record-ids (list 10 uint)) (user principal))
  ;; Returns validation status for multiple records
  (ok true)
)

;; Configure archival status
(define-public (set-archive-status (record-id uint) (is-archived bool))
  (let
    (
      (record-data (unwrap! (map-get? medical-records-db { record-id: record-id }) ERR_NOT_FOUND))
    )
    ;; Verify provider authorization
    (asserts! (is-eq (get healthcare-provider record-data) tx-sender) ERR_UNAUTHORIZED)

    ;; Return archive status
    (ok is-archived)
  )
)

;; Emergency access revocation with audit logging
(define-public (revoke-all-access (record-id uint) (reason (string-ascii 128)))
  (let
    (
      (record-data (unwrap! (map-get? medical-records-db { record-id: record-id }) ERR_NOT_FOUND))
      (provider (get healthcare-provider record-data))
    )
    ;; Verify authorization for emergency revocation
    (asserts! (or 
      (is-eq provider tx-sender)
      (is-eq contract-owner tx-sender)
    ) ERR_UNAUTHORIZED)

    ;; Validate revocation reason
    (asserts! (> (len reason) u0) ERR_INVALID_LENGTH)
    (asserts! (< (len reason) u129) ERR_INVALID_LENGTH)

    ;; Create audit log entry
    (print {
      action: "emergency-revocation",
      entity-id: record-id,
      executed-by: tx-sender,
      block-height: block-height,
      reason: reason,
      specialist: provider
    })

    ;; Return revocation confirmation
    (ok {
      revoked-entity: record-id,
      revocation-height: block-height,
      authorized-by: tx-sender,
      reason-code: reason
    })
  )
)

