# j320f-barebone

Frida Barebone (kernel-space frida) for the Samsung Galaxy J3 2016 (SM-J320F,
Unisoc SC9830A, armv7, LineageOS 7.1.2, kernel 3.10.100).

Kernel source: lineage-j3xnlte/android_kernel_samsung_sharkls @ 0502c3a
(the exact commit the phone runs - vermagic suffix g0502c3a).
Defconfig: arch/arm/configs/j3xnlte_defconfig.

The phone kernel is CONFIG_MODVERSIONS=y, so the whole kernel must be built
first to generate Module.symvers before any module can be built against it.

## Stage 1 (this workflow)
Build the entire arm kernel + modules, upload zImage, Module.symvers and
the modules.
