"""self-audit: check what public sources show about you or your own domain.

This is the only part of osint-guide that makes network requests. Every request goes through
`net.Transport`, and nothing runs without a `gates.Confirmation`.
"""
