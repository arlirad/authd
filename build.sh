#!/bin/sh
# Build authd against an Astia sysroot.
#
# The binary links libc and libastiautils dynamically: the image ships libc.so
# and libastiautils.so.1 in /lib.  The YAML parser is vendored for the host
# tests and compiled in until the sysroot's libastiautils carries it.
set -eu

root=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
sysroot=${ASTIA_SYSROOT:-/tmp/astia-zsh-build/sysroot}
crt0=${ASTIA_CRT0:-$sysroot/lib/crt0.o}
clang=${CLANG:-clang}
arch=${ASTIA_ARCH:-x86_64}

case "$arch" in
    x86_64)
        link_flags=
        shared_link_flags=
        extra_libs=
        target=${ASTIA_TARGET:-x86_64-unknown-elf}
        arch_flags=-mno-red-zone
        builtins_glob=libclang_rt.builtins-x86_64.a
        ;;
    aarch64)
        link_flags=
        shared_link_flags=
        extra_libs=
        target=${ASTIA_TARGET:-aarch64-unknown-elf}
        arch_flags="-mno-outline-atomics -mstrict-align"
        builtins_glob=libclang_rt.builtins-aarch64.a
        ;;
    ppc64)
        link_flags=-fuse-ld=lld
        # clang's ppc64 default is PIE, which -shared rejects.
        shared_link_flags=-no-pie
        # fabs() is only a compiler builtin without -fno-builtin; libm owns it.
        extra_libs="$sysroot/lib/libm.so"
        target=${ASTIA_TARGET:-powerpc64-unknown-linux-gnu}
        arch_flags="-mcpu=power8 -mabi=elfv2 -mbig-endian"
        builtins_glob=libclang_rt.builtins-powerpc64.a
        ;;
    armv7)
        link_flags=-fuse-ld=lld
        shared_link_flags=-no-pie
        extra_libs=
        target=${ASTIA_TARGET:-armv7-linux-gnueabihf}
        arch_flags="-march=armv7-a -marm -mfloat-abi=soft"
        builtins_glob=libgcc.a
        ;;
    mips64)
        link_flags=-fuse-ld=lld
        shared_link_flags=-no-pie
        extra_libs=
        target=${ASTIA_TARGET:-mips64-linux-gnuabi64}
        arch_flags="-mabi=64"
        builtins_glob=libclang_rt.builtins-mips64.a
        ;;
    *)
        echo "authd: unknown ASTIA_ARCH '$arch'" >&2
        exit 1
        ;;
esac

out=${AUTHD_BUILD:-$root/build}

if [ ! -f "$sysroot/lib/libc.so" ]; then
    echo "authd: Astia sysroot missing: $sysroot/lib/libc.so" >&2
    exit 1
fi
if [ ! -f "$crt0" ]; then
    echo "authd: Astia crt0 missing: $crt0" >&2
    exit 1
fi
if [ ! -f "$sysroot/lib/libsqlite3.a" ]; then
    echo "authd: Astia sqlite3 missing: $sysroot/lib/libsqlite3.a" >&2
    exit 1
fi

resource_dir=$($clang --target="$target" -print-resource-dir)
builtins=${ASTIA_BUILTINS:-}
if [ -z "$builtins" ]; then
    builtins=$(find "$resource_dir" -name "$builtins_glob" -print -quit 2>/dev/null || true)
fi
if [ -z "$builtins" ]; then
    builtins=$(find "$sysroot/lib" -name "$builtins_glob" -print -quit 2>/dev/null || true)
fi
if [ -z "$builtins" ] && [ "$arch" = aarch64 ]; then
    builtins=$(aarch64-linux-gnu-gcc -print-libgcc-file-name)
fi
if [ -z "$builtins" ] && [ "$arch" = armv7 ] && command -v arm-none-eabi-gcc >/dev/null 2>&1; then
    builtins=$(arm-none-eabi-gcc -print-libgcc-file-name)
fi
if [ -z "$builtins" ]; then
    echo "authd: compiler builtins not found ($builtins_glob); set ASTIA_BUILTINS" >&2
    exit 1
fi

mkdir -p "$out/obj" "$out/bin"

objects=
for source in "$root"/src/*.c "$root"/vendor/astiautils/src/yaml.c; do
    name=$(basename "$source" .c)

    "$clang" --target="$target" -ffreestanding -fno-builtin -fPIE \
        -fno-stack-protector -fno-asynchronous-unwind-tables $arch_flags \
        -ftls-model=initial-exec -nostdinc -isystem "$resource_dir/include" \
        -isystem "$sysroot/lib/include" -isystem "$sysroot/include" \
        -I"$root/src" -I"$root/vendor/astiautils/include" \
        -I"$sysroot/lib/include/dbus-1.0" \
        -Wall -Wextra -Werror \
        -c "$source" -o "$out/obj/$name.o"

    objects="$objects $out/obj/$name.o"
done

# shellcheck disable=SC2086
"$clang" --target="$target" $link_flags -nostdlib -Wl,-Bdynamic -Wl,-pie -Wl,-e,_start \
    -Wl,--dynamic-linker=/lib/ld.astia.so -Wl,-rpath-link,"$sysroot/lib" \
    -o "$out/bin/authd" "$crt0" $objects \
    "$sysroot/lib/libsqlite3.a" "$sysroot/lib/libdbus-1.so.3" \
    $extra_libs "$sysroot/lib/libc.so" "$builtins"

echo "authd: built $out/bin/authd"

# The PAM shim is a shared library, not a program: applications link -lpam
# and the shim forwards the stack to authd over D-Bus.
mkdir -p "$out/lib"

"$clang" --target="$target" -fPIC -ffreestanding -fno-builtin \
    -fno-stack-protector -fno-asynchronous-unwind-tables $arch_flags \
    -nostdinc -isystem "$resource_dir/include" \
    -isystem "$sysroot/lib/include" -isystem "$sysroot/include" \
    -I"$root/include" -I"$root/shim" -I"$sysroot/lib/include/dbus-1.0" \
    -Wall -Wextra -Werror \
    -c "$root/shim/pam.c" -o "$out/obj/pam.o"

"$clang" --target="$target" $link_flags $shared_link_flags -nostdlib -Wl,-Bdynamic -Wl,-shared \
    -Wl,-soname,libpam.so.0 \
    -o "$out/lib/libpam.so" "$out/obj/pam.o" \
    "$sysroot/lib/libdbus-1.so.3" "$sysroot/lib/libc.so" "$builtins"

echo "authd: built $out/lib/libpam.so"
