# ptloader -- freestanding PT_INTERP translation shim for static ELFs.
# ET_EXEC at a high fixed address: the kernel maps it as PT_INTERP of
# the memfd copy the injector produced, no relocations ever needed.
# x86_64 and aarch64 builds; the aarch64 one ships in the android zip.
PTL_CC      ?= cc
PTL_ZIG     ?= /home/z/my-project/tools/zig/zig
PTL_CFLAGS   = -nostdlib -static -O2 -ffreestanding -fno-stack-protector \
               -fno-asynchronous-unwind-tables -fno-builtin -Wno-everything \
               -Wl,-T,link.ld -Wl,--build-id=none \
               -Wl,-e,_start -nostartfiles

../preload/libnproot-ptloader-x86_64.so: np_ptloader.c
	mkdir -p ../preload
	$(PTL_ZIG) cc -target x86_64-linux-musl $(PTL_CFLAGS) -o $@ $<

../preload/libnproot-ptloader-aarch64.so: np_ptloader.c
	mkdir -p ../preload
	$(PTL_ZIG) cc -target aarch64-linux-musl $(PTL_CFLAGS) -o $@ $<

ptloader-clean:
	rm -f ../preload/libnproot-ptloader-*.so

.PHONY: ptloader-clean
