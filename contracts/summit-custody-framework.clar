;; summit-custody-framework

(define-constant PROTOCOL_OVERSEER tx-sender)

(define-constant STATUS_ENTRY_ABSENT (err u301))
(define-constant STATUS_ENTRY_EXISTS (err u302))
(define-constant STATUS_LABEL_INVALID (err u303))
(define-constant STATUS_METRIC_BREACH (err u304))
(define-constant STATUS_AUTH_REJECTED (err u305))
(define-constant STATUS_POSITION_INVALID (err u306))
(define-constant STATUS_OPERATION_BLOCKED (err u307))
(define-constant STATUS_ENTRY_RESTRICTED (err u308))
(define-constant STATUS_CHECK_FAILURE (err u309))
(define-constant STATUS_IDENTITY_INVALID (err u310))
(define-constant STATUS_FLAG_DUPLICATE (err u311))
(define-constant STATUS_FLAG_ABSENT (err u312))

(define-data-var sequence-tracker uint u0)

(define-map ledger-entries
  { entry-sequence: uint }
  {
    entry-label: (string-ascii 64),
    controlling-identity: principal,
    metric-value: uint,
    genesis-height: uint,
    coordinate-data: (string-ascii 32),
    supplemental-data: (string-ascii 128),
    classification-markers: (list 10 (string-ascii 32))
  }
)

(define-map ownership-index
  { controlling-identity: principal, entry-sequence: uint }
  {
    genesis-moment: uint,
    modification-moment: uint
  }
)

(define-map authorization-matrix
  { entry-sequence: uint, permitted-identity: principal }
  { 
    viewing-enabled: bool,
    authorized-via: principal,
    authorization-height: uint
  }
)

(define-public (migrate-control-rights (entry-sequence uint) (destination-identity principal))
  (let
    (
      (existing-entry (unwrap! (map-get? ledger-entries { entry-sequence: entry-sequence }) STATUS_ENTRY_ABSENT))
    )
    (asserts! (sequence-exists entry-sequence) STATUS_ENTRY_ABSENT)
    (asserts! (confirm-control-rights entry-sequence tx-sender) STATUS_AUTH_REJECTED)
    (asserts! (not (is-eq destination-identity tx-sender)) STATUS_CHECK_FAILURE)
    (asserts! (verify-identity-format destination-identity) STATUS_IDENTITY_INVALID)

    (map-set ledger-entries
      { entry-sequence: entry-sequence }
      (merge existing-entry { controlling-identity: destination-identity })
    )

    (map-set authorization-matrix
      { entry-sequence: entry-sequence, permitted-identity: destination-identity }
      {
        viewing-enabled: true,
        authorized-via: tx-sender,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

(define-public (grant-view-privilege (entry-sequence uint) (target-identity principal))
  (let
    (
      (existing-entry (unwrap! (map-get? ledger-entries { entry-sequence: entry-sequence }) STATUS_ENTRY_ABSENT))
    )
    (asserts! (sequence-exists entry-sequence) STATUS_ENTRY_ABSENT)
    (asserts! (confirm-control-rights entry-sequence tx-sender) STATUS_AUTH_REJECTED)
    (asserts! (not (is-eq target-identity tx-sender)) STATUS_CHECK_FAILURE)

    (map-set authorization-matrix
      { entry-sequence: entry-sequence, permitted-identity: target-identity }
      { 
        viewing-enabled: true,
        authorized-via: tx-sender,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

(define-public (remove-view-privilege (entry-sequence uint) (target-identity principal))
  (let
    (
      (existing-entry (unwrap! (map-get? ledger-entries { entry-sequence: entry-sequence }) STATUS_ENTRY_ABSENT))
      (auth-entry (unwrap! (map-get? authorization-matrix { entry-sequence: entry-sequence, permitted-identity: target-identity }) STATUS_AUTH_REJECTED))
    )
    (asserts! (sequence-exists entry-sequence) STATUS_ENTRY_ABSENT)
    (asserts! (confirm-control-rights entry-sequence tx-sender) STATUS_AUTH_REJECTED)
    (asserts! (not (is-eq target-identity tx-sender)) STATUS_CHECK_FAILURE)

    (map-delete authorization-matrix { entry-sequence: entry-sequence, permitted-identity: target-identity })

    (if (flag-exists entry-sequence target-identity)
      (map-delete ownership-index { controlling-identity: target-identity, entry-sequence: entry-sequence })
      true
    )
    (ok true)
  )
)

(define-public (place-interest-flag (entry-sequence uint))
  (let
    (
      (existing-entry (unwrap! (map-get? ledger-entries { entry-sequence: entry-sequence }) STATUS_ENTRY_ABSENT))
    )
    (asserts! (sequence-exists entry-sequence) STATUS_ENTRY_ABSENT)
    (asserts! (check-view-authorization entry-sequence tx-sender) STATUS_ENTRY_RESTRICTED)
    (asserts! (not (flag-exists entry-sequence tx-sender)) STATUS_FLAG_DUPLICATE)

    (map-insert ownership-index
      { controlling-identity: tx-sender, entry-sequence: entry-sequence }
      {
        genesis-moment: block-height,
        modification-moment: block-height
      }
    )
    (ok true)
  )
)

(define-public (overseer-forced-migration 
  (entry-sequence uint) 
  (destination-identity principal) 
  (justification-text (string-ascii 64)))
  (let
    (
      (existing-entry (unwrap! (map-get? ledger-entries { entry-sequence: entry-sequence }) STATUS_ENTRY_ABSENT))
    )
    (asserts! (is-eq tx-sender PROTOCOL_OVERSEER) STATUS_AUTH_REJECTED)
    (asserts! (sequence-exists entry-sequence) STATUS_ENTRY_ABSENT)
    (asserts! (verify-identity-format destination-identity) STATUS_IDENTITY_INVALID)
    (asserts! (> (len justification-text) u0) STATUS_LABEL_INVALID)
    (asserts! (< (len justification-text) u65) STATUS_LABEL_INVALID)
    (asserts! (not (is-eq destination-identity (get controlling-identity existing-entry))) STATUS_CHECK_FAILURE)

    (map-set ledger-entries
      { entry-sequence: entry-sequence }
      (merge existing-entry { controlling-identity: destination-identity })
    )

    (map-set authorization-matrix
      { entry-sequence: entry-sequence, permitted-identity: destination-identity }
      {
        viewing-enabled: true,
        authorized-via: PROTOCOL_OVERSEER,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

(define-public (run-verification-sequence 
  (entry-sequence uint) 
  (validation-token uint) 
  (process-identifier (string-ascii 32)))
  (let
    (
      (existing-entry (unwrap! (map-get? ledger-entries { entry-sequence: entry-sequence }) STATUS_ENTRY_ABSENT))
      (auth-entry (unwrap! (map-get? authorization-matrix { entry-sequence: entry-sequence, permitted-identity: tx-sender }) STATUS_ENTRY_RESTRICTED))
      (hash-computed (+ entry-sequence block-height (get metric-value existing-entry)))
    )
    (asserts! (sequence-exists entry-sequence) STATUS_ENTRY_ABSENT)
    (asserts! (check-view-authorization entry-sequence tx-sender) STATUS_ENTRY_RESTRICTED)
    (asserts! (> (len process-identifier) u0) STATUS_LABEL_INVALID)
    (asserts! (< (len process-identifier) u33) STATUS_LABEL_INVALID)
    (asserts! (> validation-token u0) STATUS_CHECK_FAILURE)

    (asserts! (is-eq (mod hash-computed u1000) (mod validation-token u1000)) STATUS_CHECK_FAILURE)

    (map-set authorization-matrix
      { entry-sequence: entry-sequence, permitted-identity: tx-sender }
      (merge auth-entry { authorization-height: block-height })
    )

    (ok hash-computed)
  )
)


(define-private (verify-label-single (label-text (string-ascii 32)))
  (and 
    (> (len label-text) u0)
    (< (len label-text) u33)
  )
)

(define-private (verify-label-batch (label-collection (list 10 (string-ascii 32))))
  (and
    (> (len label-collection) u0)
    (<= (len label-collection) u10)
    (is-eq (len (filter verify-label-single label-collection)) (len label-collection))
  )
)

(define-private (check-metric-bounds (metric-input uint))
  (and (> metric-input u0) (< metric-input u1000000000))
)

(define-private (sequence-exists (entry-sequence uint))
  (is-some (map-get? ledger-entries { entry-sequence: entry-sequence }))
)

(define-private (confirm-control-rights (entry-sequence uint) (identity-check principal))
  (match (map-get? ledger-entries { entry-sequence: entry-sequence })
    entry-data (is-eq (get controlling-identity entry-data) identity-check)
    false
  )
)

(define-private (verify-identity-format (identity-check principal))
  (not (is-eq identity-check 'ST000000000000000000002AMW42H))
)

(define-private (check-view-authorization (entry-sequence uint) (identity-check principal))
  (match (map-get? authorization-matrix { entry-sequence: entry-sequence, permitted-identity: identity-check })
    auth-data (get viewing-enabled auth-data)
    false
  )
)

(define-private (flag-exists (entry-sequence uint) (identity-check principal))
  (is-some (map-get? ownership-index { controlling-identity: identity-check, entry-sequence: entry-sequence }))
)

(define-private (retrieve-metric-value (entry-sequence uint))
  (default-to u0 
    (get metric-value 
      (map-get? ledger-entries { entry-sequence: entry-sequence })
    )
  )
)

(define-public (create-ledger-entry 
  (label-input (string-ascii 64)) 
  (metric-input uint) 
  (coordinate-input (string-ascii 32)) 
  (metadata-input (string-ascii 128)) 
  (markers-input (list 10 (string-ascii 32))))
  (let
    (
      (next-sequence (+ (var-get sequence-tracker) u1))
    )
    (asserts! (> (len label-input) u0) STATUS_LABEL_INVALID)
    (asserts! (< (len label-input) u65) STATUS_LABEL_INVALID)
    (asserts! (check-metric-bounds metric-input) STATUS_METRIC_BREACH)
    (asserts! (> (len coordinate-input) u0) STATUS_POSITION_INVALID)
    (asserts! (< (len coordinate-input) u33) STATUS_POSITION_INVALID)
    (asserts! (> (len metadata-input) u0) STATUS_LABEL_INVALID)
    (asserts! (< (len metadata-input) u129) STATUS_LABEL_INVALID)
    (asserts! (verify-label-batch markers-input) STATUS_LABEL_INVALID)

    (map-insert ledger-entries
      { entry-sequence: next-sequence }
      {
        entry-label: label-input,
        controlling-identity: tx-sender,
        metric-value: metric-input,
        genesis-height: block-height,
        coordinate-data: coordinate-input,
        supplemental-data: metadata-input,
        classification-markers: markers-input
      }
    )

    (map-insert authorization-matrix
      { entry-sequence: next-sequence, permitted-identity: tx-sender }
      { 
        viewing-enabled: true,
        authorized-via: tx-sender,
        authorization-height: block-height
      }
    )

    (var-set sequence-tracker next-sequence)
    (ok next-sequence)
  )
)

(define-public (update-ledger-entry 
  (entry-sequence uint) 
  (refreshed-label (string-ascii 64)) 
  (refreshed-metric uint) 
  (refreshed-coordinate (string-ascii 32)) 
  (refreshed-metadata (string-ascii 128)) 
  (refreshed-markers (list 10 (string-ascii 32))))
  (let
    (
      (existing-entry (unwrap! (map-get? ledger-entries { entry-sequence: entry-sequence }) STATUS_ENTRY_ABSENT))
    )
    (asserts! (sequence-exists entry-sequence) STATUS_ENTRY_ABSENT)
    (asserts! (is-eq (get controlling-identity existing-entry) tx-sender) STATUS_AUTH_REJECTED)
    (asserts! (> (len refreshed-label) u0) STATUS_LABEL_INVALID)
    (asserts! (< (len refreshed-label) u65) STATUS_LABEL_INVALID)
    (asserts! (check-metric-bounds refreshed-metric) STATUS_METRIC_BREACH)
    (asserts! (> (len refreshed-coordinate) u0) STATUS_POSITION_INVALID)
    (asserts! (< (len refreshed-coordinate) u33) STATUS_POSITION_INVALID)
    (asserts! (> (len refreshed-metadata) u0) STATUS_LABEL_INVALID)
    (asserts! (< (len refreshed-metadata) u129) STATUS_LABEL_INVALID)
    (asserts! (verify-label-batch refreshed-markers) STATUS_LABEL_INVALID)

    (map-set ledger-entries
      { entry-sequence: entry-sequence }
      (merge existing-entry { 
        entry-label: refreshed-label, 
        metric-value: refreshed-metric, 
        coordinate-data: refreshed-coordinate, 
        supplemental-data: refreshed-metadata, 
        classification-markers: refreshed-markers 
      })
    )
    (ok true)
  )
)

(define-public (create-audit-record 
  (entry-sequence uint) 
  (operation-identifier (string-ascii 32)) 
  (record-metadata (string-ascii 96)))
  (let
    (
      (existing-entry (unwrap! (map-get? ledger-entries { entry-sequence: entry-sequence }) STATUS_ENTRY_ABSENT))
    )
    (asserts! (sequence-exists entry-sequence) STATUS_ENTRY_ABSENT)
    (asserts! (check-view-authorization entry-sequence tx-sender) STATUS_ENTRY_RESTRICTED)
    (asserts! (> (len operation-identifier) u0) STATUS_LABEL_INVALID)
    (asserts! (< (len operation-identifier) u33) STATUS_LABEL_INVALID)
    (asserts! (> (len record-metadata) u0) STATUS_LABEL_INVALID)
    (asserts! (< (len record-metadata) u97) STATUS_LABEL_INVALID)

    (map-set authorization-matrix
      { entry-sequence: entry-sequence, permitted-identity: tx-sender }
      { 
        viewing-enabled: true,
        authorized-via: tx-sender,
        authorization-height: block-height
      }
    )

    (ok block-height)
  )
)

(define-public (validate-data-consistency (entry-sequence uint))
  (let
    (
      (existing-entry (unwrap! (map-get? ledger-entries { entry-sequence: entry-sequence }) STATUS_ENTRY_ABSENT))
      (controller-auth-entry (map-get? authorization-matrix { entry-sequence: entry-sequence, permitted-identity: (get controlling-identity existing-entry) }))
    )
    (asserts! (sequence-exists entry-sequence) STATUS_ENTRY_ABSENT)
    (asserts! (confirm-control-rights entry-sequence tx-sender) STATUS_AUTH_REJECTED)

    (asserts! (is-some controller-auth-entry) STATUS_ENTRY_RESTRICTED)
    (asserts! (and (> (len (get entry-label existing-entry)) u0) (< (len (get entry-label existing-entry)) u65)) STATUS_LABEL_INVALID)
    (asserts! (check-metric-bounds (get metric-value existing-entry)) STATUS_METRIC_BREACH)
    (asserts! (and (> (len (get coordinate-data existing-entry)) u0) (< (len (get coordinate-data existing-entry)) u33)) STATUS_POSITION_INVALID)
    (asserts! (and (> (len (get supplemental-data existing-entry)) u0) (< (len (get supplemental-data existing-entry)) u129)) STATUS_LABEL_INVALID)
    (asserts! (verify-label-batch (get classification-markers existing-entry)) STATUS_LABEL_INVALID)

    (ok true)
  )
)

