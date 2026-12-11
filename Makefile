.PHONY: check

# 唯一检查入口：verifier 与 CI 只调用这个目标。
check:
	@echo "make check 尚未定义：在 Makefile 里填入本项目的格式/静态检查/测试/构建命令" >&2
	@exit 1
