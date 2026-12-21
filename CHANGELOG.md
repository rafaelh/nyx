# Change Log

## Version 1.1 (unreleased)
- **Auto-Update** nyx now updates itself. When you open `nyx setup` or `nyx view`, it checks in the
  background for a newer release. If there is one, it downloads the build for your platform, checks
  it against the release's SHA256SUMS and replaces the nyx executable, then asks you to restart.
  This behaviour can be turned off in _Settings_.

## Version 1.0
- **Initial Release** nyx provides reconnaisance of a target domain, asn, or organisation. By
  default it connects to the sites the same way a standard internet user would. Optionally it can be
  entirely passive and not contact the target systems at all. It can work through a SOCKS5 relay for
  setups where you want it to run inside a sandbox. Once recon is finished there is an inbuilt
  viewer to review the surface area and make notes. The discovered scope can then be used as a
  reference for an agent, providing it with a place to store it's own notes and guidance to keep it
  inside that scope.
