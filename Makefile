.PHONY: check test lint docs-check release-check

PYTHON ?= python3

check: lint docs-check release-check test

lint:
	@$(PYTHON) -m py_compile bin/colab_keyring.py bin/colab_token.py bin/colab_mcp.py bin/kestrel_common.py bin/snipe_probe_round.py scripts/tg_bot.py scripts/hot_swap.py scripts/check_docs.py scripts/bootstrap_qwen4_g4_basalt_dual.py examples/post_boot_hook.py examples/llama_server_hook.py examples/llama_swap_hook.py examples/_hook_common.py examples/image_server_hook.py examples/remote/krea2_server.py tests/test_kestrel.py
	@bash -n keepalive.sh install.sh scripts/snipe.sh scripts/release-check.sh scripts/prepull/krea2-nsfw-l4.sh bin/mcp_lib.sh bin/mcp_acct.sh bin/tg_notify.sh bin/kestrel-login

docs-check:
	@$(PYTHON) scripts/check_docs.py

release-check:
	@bash scripts/release-check.sh --ci

test:
	@$(PYTHON) -W default -m unittest discover -s tests -p 'test_*.py' -v
