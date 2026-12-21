# Changelog

## 2026-12-21

### Changed

- The function calls `https://api.hostsherlock.com` when
  `EMAILSHERLOCK_API_BASE_URL` is not set. Before, the default was
  `https://api.emailsherlock.com`, the API's previous host name, which keeps
  working until a date announced separately. Redeploy the function to pick up
  the new default; a set `EMAILSHERLOCK_API_BASE_URL` is unaffected.

## 0.1.0 - 2026-06-17

- Initial release: Before User Created auth hook over
  `POST /v1/verify/single` (EM-1030).
