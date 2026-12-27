# Changelog

All notable changes to this site are documented here.

## 2026-12-27

### Fixed

- The registry page escapes every record value before it renders it, in one module (registry-render.js). Record text that looks like markup, such as `<system>` in the indicators of AVE-2026-00016 and `<external-domain>` in AVE-2026-00049, is now shown as text. Reference links are made only from https addresses.
