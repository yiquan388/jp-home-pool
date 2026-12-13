# jp-home-pool

Auto-refreshed Japan-only Mihomo proxy-provider pool built from public
VPN Gate volunteer nodes.

- `pool.yaml` contains only public volunteer node definitions.
- It contains no airport subscription, password, token, or personal data.
- GitHub Actions rebuilds it every 6 hours: JP, TCP only,
  `public-vpn` relays excluded, hosting IPs excluded when ip-api responds.
- `main-config-template.yaml` is the local FlClash/Mihomo main config.
  Fill in your own airport subscription and this repo's `pool.yaml` URL
  locally; never commit the filled-in main config.

Important accounts, passwords, and payments should not use volunteer exits.
