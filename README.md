# libfaest

A fast C implementation of [FAEST](https://faest.info) 3.0, the post-quantum signature scheme built on AES.

It supports all the parameter sets, picks the fastest code for the CPU at runtime, and has a small API in the style of [libaegis](https://github.com/aegis-aead/libaegis).

## License

MIT.
The software AES of the portable implementation comes from libsodium (ISC license).
