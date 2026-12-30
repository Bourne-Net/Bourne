# SPDX-License-Identifier: GPL-2.0
#
# kernel/Makefile - Builds, signs, packages (Docker), loads & unloads unified
# `bourne.ko` (AF_INET proto 253 sidecar TX pool + built-in NIC backends under
# `kernel/net/`).
#
# All Kbuild intermediates and final `.ko` are isolated under `build/kernel/`
# so `kernel/` and `kernel/net/` remain strictly source-only across Linux 5.4..7.x.

SHELL        := /bin/bash
ROOT_DIR     := $(abspath $(CURDIR)/..)
MOD          := bourne
ASM_COMPAT   := $(CURDIR)/asm_compat.h
SIGN_SCRIPT  ?= $(abspath $(CURDIR)/sign_ko.sh)
UAPI_HDR     := $(ROOT_DIR)/include/uapi.h

HOST_KVER    := $(shell uname -r)
KERNEL       ?= $(or $(KVER),$(HOST_KVER))
KDIR         ?= $(if $(wildcard /lib/modules/$(KERNEL)/build/Makefile),/lib/modules/$(KERNEL)/build,$(if $(wildcard /usr/src/linux-headers-$(KERNEL)/Makefile),/usr/src/linux-headers-$(KERNEL),$(if $(wildcard $(ROOT_DIR)/kheaders/$(KERNEL)/Makefile),$(ROOT_DIR)/kheaders/$(KERNEL),/lib/modules/$(KERNEL)/build)))
REAL_KDIR    := $(if $(wildcard $(KDIR)/Makefile),$(abspath $(KDIR)),$(if $(wildcard $(ROOT_DIR)/$(KDIR)/Makefile),$(abspath $(ROOT_DIR)/$(KDIR)),$(if $(wildcard $(ROOT_DIR)/kheaders/$(KDIR)/Makefile),$(abspath $(ROOT_DIR)/kheaders/$(KDIR)),$(KDIR))))

BUILD_DIR    ?= $(ROOT_DIR)/build/kernel
KBUILD_DIR   := $(BUILD_DIR)/kbuild-$(KERNEL)
DOCKER_CTX   := $(BUILD_DIR)/docker-ctx-$(KERNEL)
DOCKER_IMAGE ?= bourne-sidecar
KO           := $(BUILD_DIR)/$(MOD)_$(KERNEL).ko

TOP_SRCS     := main.c pool.c datapath.c sock.c
TOP_HDRS     := $(notdir $(wildcard $(CURDIR)/*.h))
NET_SRCS     := mlx5_core.c i40e.c virtio_net.c

.DEFAULT_GOAL := build
.PHONY: build sign install uninstall docker clean

build:
	@if [[ ! -f "$(REAL_KDIR)/Makefile" ]]; then \
		echo "$(MOD): 未找到内核构建目录 $(REAL_KDIR)" >&2; \
		exit 1; \
	fi
	@if [[ ! -f "$(UAPI_HDR)" ]]; then \
		echo "$(MOD): 未找到共享 ABI 头文件 $(UAPI_HDR)" >&2; \
		exit 1; \
	fi
	@mkdir -p "$(KBUILD_DIR)/net"
	@for f in $(TOP_SRCS) $(TOP_HDRS); do \
		ln -sfn "$(CURDIR)/$$f" "$(KBUILD_DIR)/$$f"; \
	done
	@ln -sfn "$(UAPI_HDR)" "$(KBUILD_DIR)/uapi.h"
	@for f in $(NET_SRCS); do \
		ln -sfn "$(CURDIR)/net/$$f" "$(KBUILD_DIR)/net/$$f"; \
	done
	@printf 'obj-m += %s.o\n%s-objs := main.o pool.o datapath.o sock.o net/mlx5_core.o net/i40e.o net/virtio_net.o\nccflags-y += -I%s -I%s\n' \
		"$(MOD)" "$(MOD)" "$(CURDIR)" "$(ROOT_DIR)/include" > "$(KBUILD_DIR)/Kbuild.tmp"
	@cmp -s "$(KBUILD_DIR)/Kbuild.tmp" "$(KBUILD_DIR)/Kbuild" 2>/dev/null \
		&& rm -f "$(KBUILD_DIR)/Kbuild.tmp" \
		|| mv -f "$(KBUILD_DIR)/Kbuild.tmp" "$(KBUILD_DIR)/Kbuild"
	@cc_bin="$(CC)"; \
	has_asm_inline() { \
		printf 'void __t(void){asm __inline("");}\n' | "$$1" -x c -c - -o /dev/null >/dev/null 2>&1; \
	}; \
	if [[ "$(origin CC)" == "default" ]] && ! has_asm_inline "$$cc_bin"; then \
		for d in /opt/rh/gcc-toolset-{14,13,12,11,10,9}/root/usr/bin \
		         /opt/rh/devtoolset-{11,10,9,8}/root/usr/bin; do \
			if [[ -x "$$d/gcc" ]] && has_asm_inline "$$d/gcc"; then \
				export PATH="$$d:$$PATH"; \
				cc_bin="$$d/gcc"; \
				break; \
			fi; \
		done; \
	fi; \
	extra_kcflags="$(KCFLAGS)"; \
	if [[ -f "$(ASM_COMPAT)" ]] && ! has_asm_inline "$$cc_bin"; then \
		extra_kcflags="$$extra_kcflags -include $(ASM_COMPAT) -DBOURNE_NO_ASM_INLINE"; \
	fi; \
	$(MAKE) -C "$(REAL_KDIR)" M="$(KBUILD_DIR)" CONFIG_DEBUG_INFO_BTF_MODULES= KCFLAGS="$$extra_kcflags" modules
	cp -f "$(KBUILD_DIR)/$(MOD).ko" "$(KO)"
	@if command -v objcopy >/dev/null 2>&1; then \
		objcopy --remove-section=.BTF --remove-section=.BTF.base "$(KO)" 2>/dev/null || true; \
	fi

sign: $(if $(filter build,$(MAKECMDGOALS)),build)
	@if [[ ! -f "$(SIGN_SCRIPT)" ]]; then \
		echo "$(MOD): 未找到签名脚本 $(SIGN_SCRIPT)" >&2; \
		exit 1; \
	fi
	@if [[ ! -f "$(KO)" ]]; then \
		$(MAKE) build; \
	fi
	@if tail -c 28 "$(KO)" 2>/dev/null | tr -d '\0' | grep -q "~Module signature appended~"; then \
		echo "$(MOD): $(KO) 已包含模块签名，跳过重复签名"; \
	else \
		bash "$(SIGN_SCRIPT)" "$(KO)"; \
	fi

install: $(if $(filter build,$(MAKECMDGOALS)),build) $(if $(filter sign,$(MAKECMDGOALS)),sign)
	@need_build=1; \
	if [[ -f "$(KO)" ]] && tail -c 28 "$(KO)" 2>/dev/null | tr -d '\0' | grep -q "~Module signature appended~"; then \
		ko_ver=$$(modinfo -F vermagic "$(KO)" 2>/dev/null | awk '{print $$1}'); \
		if [[ "$$ko_ver" == "$$(uname -r)" ]]; then \
			need_build=0; \
		fi; \
	fi; \
	if [[ $$need_build -eq 1 && -z "$(filter build,$(MAKECMDGOALS))" ]]; then \
		$(MAKE) build; \
	fi
	@if [[ $${EUID:-$$(id -u)} -ne 0 ]]; then \
		echo "$(MOD): make install 需要 root 权限" >&2; \
		exit 1; \
	fi
	@if [[ -d "/sys/module/$(MOD)" ]]; then \
		rmmod "$(MOD)"; \
	fi
	@insmod "$(KO)"
	@echo "$(MOD): 已加载 $(KO) (AF_INET proto 253 就绪，内置 mlx5_core/i40e/virtio_net 后端)"

docker: clean build
	@rm -rf "$(DOCKER_CTX)"
	@mkdir -p "$(DOCKER_CTX)"
	@cp -f "$(CURDIR)/Dockerfile" "$(CURDIR)/entrypoint.sh" "$(KO)" "$(DOCKER_CTX)/"
	docker build -t "$(DOCKER_IMAGE)" -f "$(DOCKER_CTX)/Dockerfile" "$(DOCKER_CTX)"
	@rm -rf "$(DOCKER_CTX)"
	@echo "$(MOD): 镜像 $(DOCKER_IMAGE) 已构建（已 clean 并内置最新 $(MOD)_$(KERNEL).ko）"

uninstall:
	@if [[ $${EUID:-$$(id -u)} -ne 0 ]]; then \
		echo "$(MOD): make uninstall 需要 root 权限" >&2; \
		exit 1; \
	fi
	@if [[ -d "/sys/module/$(MOD)" ]]; then \
		rmmod "$(MOD)"; \
		echo "$(MOD): 已卸载"; \
	fi

clean:
	rm -rf "$(BUILD_DIR)" "$(CURDIR)/build"
	rm -f "$(CURDIR)"/*.o "$(CURDIR)"/*.ko "$(CURDIR)"/*.mod "$(CURDIR)"/*.mod.c \
	      "$(CURDIR)"/.*.cmd "$(CURDIR)"/.module-common.o \
	      "$(CURDIR)"/modules.order "$(CURDIR)"/Module.symvers \
	      "$(CURDIR)"/net/*.o "$(CURDIR)"/net/.*.cmd
