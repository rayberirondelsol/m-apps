# SPDX-License-Identifier: MIT
# Hub Check: which slots have a new version on thefirmwarehub.com, over WiFi and TLS 1.3. Built small; the crypto's
# hot loops are few and slow work is fine (a check takes seconds).
hubcheck_OPT := $(RUST_OPT)
# TLS keeps a few KB of handshake on the stack (the ClientHello, a certificate list, the catalog's read buffer).
hubcheck_STACK := 0x8000
APP_TESTS += tests/hubcheck_test.py
