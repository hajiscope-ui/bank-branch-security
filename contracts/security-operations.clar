
(define-map security-personnel
  { personnel-id: principal }
  { name: (string-ascii 50), clearance-level: (string-ascii 20), status: (string-ascii 20), hire-date: uint }
)

(define-map threat-assessments
  { assessment-id: uint }
  { branch-location: (string-ascii 40), threat-level: (string-ascii 20), assessment-date: uint, assessor: principal }
)

(define-map alarm-systems
  { system-id: uint }
  { branch-location: (string-ascii 40), system-type: (string-ascii 30), status: (string-ascii 20), last-maintenance: uint }
)

(define-map incident-logs
  { incident-id: uint }
  { branch-location: (string-ascii 40), incident-type: (string-ascii 30), severity: (string-ascii 20), response-time: uint, resolved: bool }
)

(define-data-var assessment-counter uint u0)
(define-data-var system-counter uint u0)
(define-data-var incident-counter uint u0)

(define-public (enroll-security-personnel (personnel-id principal) (name (string-ascii 50)) (clearance-level (string-ascii 20)))
  (begin
    (map-insert security-personnel { personnel-id: personnel-id } { name: name, clearance-level: clearance-level, status: "active", hire-date: u0 })
    (ok true)
  )
)

(define-public (record-threat-assessment (branch-location (string-ascii 40)) (threat-level (string-ascii 20)) (assessor principal))
  (begin
    (let ((assessment-id (var-get assessment-counter)))
      (map-insert threat-assessments { assessment-id: assessment-id } { branch-location: branch-location, threat-level: threat-level, assessment-date: u0, assessor: assessor })
      (var-set assessment-counter (+ assessment-id u1))
      (ok assessment-id)
    )
  )
)

(define-public (register-alarm-system (branch-location (string-ascii 40)) (system-type (string-ascii 30)))
  (begin
    (let ((system-id (var-get system-counter)))
      (map-insert alarm-systems { system-id: system-id } { branch-location: branch-location, system-type: system-type, status: "operational", last-maintenance: u0 })
      (var-set system-counter (+ system-id u1))
      (ok system-id)
    )
  )
)

(define-public (log-incident (branch-location (string-ascii 40)) (incident-type (string-ascii 30)) (severity (string-ascii 20)) (response-time uint))
  (begin
    (let ((incident-id (var-get incident-counter)))
      (map-insert incident-logs { incident-id: incident-id } { branch-location: branch-location, incident-type: incident-type, severity: severity, response-time: response-time, resolved: false })
      (var-set incident-counter (+ incident-id u1))
      (ok incident-id)
    )
  )
)

(define-public (resolve-incident (incident-id uint))
  (match (map-get? incident-logs { incident-id: incident-id })
    incident (begin
      (map-set incident-logs { incident-id: incident-id } (merge incident { resolved: true }))
      (ok true)
    )
    (err u1)
  )
)

(define-read-only (get-personnel (personnel-id principal))
  (map-get? security-personnel { personnel-id: personnel-id })
)

(define-read-only (get-threat-assessment (assessment-id uint))
  (map-get? threat-assessments { assessment-id: assessment-id })
)

(define-read-only (get-alarm-system (system-id uint))
  (map-get? alarm-systems { system-id: system-id })
)

(define-read-only (get-incident (incident-id uint))
  (map-get? incident-logs { incident-id: incident-id })
)

