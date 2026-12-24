(in-package #:dns-backend-system)

;;; OS status codes → status keywords (BRIEF.md, "Status keywords").

(defparameter *h-errno-statuses*
  '((0 . :ok) (1 . :name-error) (2 . :again) (3 . :failure) (4 . :no-data))
  "res_nquery's h_errno: HOST_NOT_FOUND, TRY_AGAIN, NO_RECOVERY, NO_DATA.")

(defparameter *windows-statuses*
  '((0 . :ok) (9003 . :name-error) (9501 . :no-data) (1460 . :again) (9002 . :failure)
    (11001 . :name-error) (11002 . :again) (11003 . :failure) (11004 . :no-data))
  "DnsQuery_W's DNS_STATUS: DNS_ERROR_RCODE_NAME_ERROR, DNS_INFO_NO_RECORDS,
ERROR_TIMEOUT, DNS_ERROR_RCODE_SERVER_FAILURE, and the WSA* codes it can pass on.")

(defparameter *gai-statuses*
  #+windows '((0 . :ok) (11001 . :name-error) (11002 . :again) (11003 . :failure)
              (11004 . :no-data))
  #+(and (not windows) (or darwin macos macosx))
  '((0 . :ok) (8 . :name-error) (2 . :again) (4 . :failure) (7 . :no-data))
  #+(and (not windows) (not (or darwin macos macosx)))
  '((0 . :ok) (-2 . :name-error) (-3 . :again) (-4 . :failure) (-5 . :no-data))
  "getaddrinfo's EAI_* values on this OS (WSA* on Windows). The last table is glibc's.")

(defun native-status (source code)
  "The status keyword for the OS code CODE from SOURCE.
SOURCE is :GAI (getaddrinfo EAI_*, this OS's values; WSA* on Windows), :H-ERRNO
(res_nquery's h_errno) or :WINDOWS (DnsQuery_W's DNS_STATUS). The result is one of
:OK, :NAME-ERROR, :NO-DATA, :AGAIN or :FAILURE; an unknown nonzero code is :FAILURE."
  (check-type source (member :gai :h-errno :windows))
  (check-type code integer)
  (or (cdr (assoc code (ecase source
                         (:gai *gai-statuses*)
                         (:h-errno *h-errno-statuses*)
                         (:windows *windows-statuses*))))
      (if (zerop code) :ok :failure)))
