# Bourne core: userspace libbourne + kernel sidecar TX engine.

.PHONY: all build lib kernel test clean

all: lib kernel

build: all

lib:
	$(MAKE) -C lib

kernel:
	$(MAKE) -C kernel

test: lib
	$(MAKE) -C lib test

clean:
	$(MAKE) -C lib clean
	$(MAKE) -C kernel clean
	rm -rf build
