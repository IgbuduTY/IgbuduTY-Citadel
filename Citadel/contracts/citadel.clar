;; Citadel: Hierarchical Role-Based Access Control Engine
;; A permissioning framework providing:
;; 1. Wardens to define and assign hierarchical roles
;; 2. Agents to request elevated clearance levels
;; 3. Gated resource access governed by role tiers
;; 4. Central command oversight of permission policies

(define-constant central-command tx-sender)

;; Citadel fault signals
(define-constant err-clearance-denied (err u1100))
(define-constant err-role-already-exists (err u1101))
(define-constant err-role-unknown (err u1102))
(define-constant err-assignment-finalized (err u1103))
(define-constant err-assignment-pending (err u1104))
(define-constant err-tier-mismatch (err u1105))
(define-constant err-not-warden (err u1106))
(define-constant err-not-agent (err u1107))
(define-constant err-endorsement-recorded (err u1108))
(define-constant err-review-period-elapsed (err u1109))
(define-constant err-tier-floor-unmet (err u1110))
(define-constant err-command-restricted (err u1111))
(define-constant err-role-locked (err u1112))
(define-constant err-blank-role-title (err u1113))
(define-constant err-blank-access-scope (err u1114))
(define-constant err-blank-clearance-proof (err u1115))

;; Role assignments registry
(define-map role-assignments
  { assignment-ref: uint }
  {
    warden: principal,
    role-title: (string-ascii 64),
    access-scope: (string-ascii 256),
    clearance-proof: (string-ascii 256),
    assigned-at-block: uint,
    review-deadline: uint,
    tier-floor: uint,
    highest-tier: uint,
    senior-endorser: (optional principal),
    endorsements-open: bool,
    finalized: bool
  }
)

(define-map endorser-evaluations
  { assignment-ref: uint, endorser: principal }
  { tier-level: uint, evaluated-at-block: uint }
)

;; Assignment reference counter
(define-data-var assignment-ref-counter uint u1)

;; Administrative overhead (1% = 100 basis points)
(define-data-var overhead-bps uint u100)

;; Citadel queries

(define-read-only (get-role-assignment (assignment-ref uint))
  (map-get? role-assignments { assignment-ref: assignment-ref })
)

(define-read-only (get-endorser-evaluation (assignment-ref uint) (endorser principal))
  (map-get? endorser-evaluations { assignment-ref: assignment-ref, endorser: endorser })
)

(define-read-only (assignment-exists (assignment-ref uint))
  (is-some (get-role-assignment assignment-ref))
)

(define-read-only (is-endorsements-open (assignment-ref uint))
  (match (get-role-assignment assignment-ref)
    role-info (and
                (get endorsements-open role-info)
                (< block-height (get review-deadline role-info))
              )
    false
  )
)

(define-read-only (is-assignment-finalized (assignment-ref uint))
  (match (get-role-assignment assignment-ref)
    role-info (>= block-height (get review-deadline role-info))
    false
  )
)

(define-read-only (get-next-assignment-ref)
  (var-get assignment-ref-counter)
)

(define-read-only (get-overhead-bps)
  (var-get overhead-bps)
)

(define-read-only (compute-overhead (amount uint))
  (/ (* amount (var-get overhead-bps)) u10000)
)

;; Private utilities

(define-private (compute-warden-net (amount uint))
  (- amount (compute-overhead amount))
)

(define-private (valid-role-title (title (string-ascii 64)))
  (> (len title) u0)
)

(define-private (valid-access-scope (scope (string-ascii 256)))
  (> (len scope) u0)
)

(define-private (valid-clearance-proof (proof (string-ascii 256)))
  (> (len proof) u0)
)

;; Core role operations

(define-public (create-role-assignment
                (role-title (string-ascii 64))
                (access-scope (string-ascii 256))
                (clearance-proof (string-ascii 256))
                (review-window uint)
                (tier-floor uint))
  (let ((assignment-ref (var-get assignment-ref-counter))
        (assigned-at-block block-height)
        (review-deadline (+ block-height review-window)))
    (begin
      (asserts! (valid-role-title role-title) err-blank-role-title)
      (asserts! (valid-access-scope access-scope) err-blank-access-scope)
      (asserts! (valid-clearance-proof clearance-proof) err-blank-clearance-proof)
      (asserts! (> review-window u0) err-review-period-elapsed)
      (asserts! (> tier-floor u0) err-tier-floor-unmet)

      (map-set role-assignments
        { assignment-ref: assignment-ref }
        {
          warden: tx-sender,
          role-title: role-title,
          access-scope: access-scope,
          clearance-proof: clearance-proof,
          assigned-at-block: assigned-at-block,
          review-deadline: review-deadline,
          tier-floor: tier-floor,
          highest-tier: u0,
          senior-endorser: none,
          endorsements-open: true,
          finalized: false
        }
      )

      (var-set assignment-ref-counter (+ assignment-ref u1))

      (ok assignment-ref)
    )
  )
)

(define-public (endorse-assignment (assignment-ref uint) (tier-level uint))
  (let ((role-info (unwrap! (get-role-assignment assignment-ref) err-role-unknown)))
    (begin
      (asserts! (get endorsements-open role-info) err-role-locked)
      (asserts! (< block-height (get review-deadline role-info)) err-assignment-finalized)

      (asserts! (if (is-some (get senior-endorser role-info))
                   (> tier-level (get highest-tier role-info))
                   (>= tier-level (get tier-floor role-info)))
               err-tier-mismatch)

      (map-set endorser-evaluations
        { assignment-ref: assignment-ref, endorser: tx-sender }
        { tier-level: tier-level, evaluated-at-block: block-height }
      )

      (map-set role-assignments
        { assignment-ref: assignment-ref }
        (merge role-info {
          highest-tier: tier-level,
          senior-endorser: (some tx-sender)
        })
      )

      (ok true)
    )
  )
)

(define-public (finalize-assignment (assignment-ref uint))
  (let ((role-info (unwrap! (get-role-assignment assignment-ref) err-role-unknown)))
    (begin
      (asserts! (is-eq tx-sender (get warden role-info)) err-not-warden)
      (asserts! (get endorsements-open role-info) err-role-locked)
      (asserts! (< block-height (get review-deadline role-info)) err-assignment-finalized)

      (map-set role-assignments
        { assignment-ref: assignment-ref }
        (merge role-info {
          endorsements-open: false,
          review-deadline: block-height
        })
      )

      (ok true)
    )
  )
)

(define-public (revoke-role (assignment-ref uint))
  (let ((role-info (unwrap! (get-role-assignment assignment-ref) err-role-unknown)))
    (begin
      (asserts! (is-eq tx-sender (get warden role-info)) err-not-warden)
      (asserts! (get endorsements-open role-info) err-role-locked)
      (asserts! (is-eq (get highest-tier role-info) u0) err-tier-mismatch)

      (map-set role-assignments
        { assignment-ref: assignment-ref }
        (merge role-info { endorsements-open: false })
      )

      (ok true)
    )
  )
)

;; Command administration

(define-public (configure-overhead (updated-bps uint))
  (begin
    (asserts! (is-eq tx-sender central-command) err-command-restricted)
    (asserts! (<= updated-bps u1000) err-clearance-denied)
    (ok (var-set overhead-bps updated-bps))
  )
)
