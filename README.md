# libfaest

A fast C implementation of [FAEST](https://faest.info) 3.0, the post-quantum signature scheme built on AES.

It supports all the parameter sets, picks the fastest code for the CPU at runtime, and has a small API in the style of [libaegis](https://github.com/aegis-aead/libaegis).

## Building

With Zig:

```sh
zig build -Drelease
```

The library and the headers go to `zig-out`.
`zig build test -Drelease` runs the tests.

With CMake:

```sh
mkdir build && cd build
cmake -DCMAKE_INSTALL_PREFIX=/install/prefix ..
make install
```

Add `-DBUILD_SHARED_LIBS=On` for a shared library.

You can also add the `.c` files of `src` to your own project, with `src/include` in the include path.

## License

MIT.
The software AES of the portable implementation comes from libsodium (ISC license).
