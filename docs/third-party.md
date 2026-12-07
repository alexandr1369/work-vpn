# Third-party Windows components

Work VPN uses OpenConnect as a separate process. The 0.1.8 Windows package includes OpenConnect 9.21, the MinGW runtime libraries supplied by that build, the signed Wintun 0.14.1 AMD64 DLL and the Microsoft .NET 10 runtime.

- [OpenConnect 9.21 release and source](https://www.infradead.org/openconnect/download.html). The source tarball is also attached to the Work VPN release. See the [upstream license and additional notices](https://www.infradead.org/openconnect/licence.html).
- [Original OpenConnect 9.21 MinGW64/GnuTLS build job](https://gitlab.com/openconnect/openconnect/-/jobs/14877945030). The OpenConnect and dependency binaries in the MSI match the corresponding files in this job artifact byte for byte. See the [tagged CI recipe](https://gitlab.com/openconnect/openconnect/-/blob/v9.21/.gitlab-ci.yml) and [MinGW build-image source](https://gitlab.com/openconnect/build-images).
- [Wintun 0.14.1 upstream archive](https://www.wintun.net/builds/wintun-0.14.1.zip). The distributed DLL matches the AMD64 binary in that archive. See the [prebuilt-binary license](wintun-license.txt).
- [Microsoft .NET Runtime source and notices](https://github.com/dotnet/runtime).

## MinGW dependency source packages

- [GCC runtime (libgcc_s_seh-1)](https://src.fedoraproject.org/rpms/mingw-gcc)
- [GMP (libgmp-10)](https://src.fedoraproject.org/rpms/mingw-gmp)
- [GnuTLS (libgnutls-30)](https://src.fedoraproject.org/rpms/mingw-gnutls)
- [libiconv (iconv)](https://src.fedoraproject.org/rpms/mingw-libiconv)
- [GNU gettext (libintl-8)](https://src.fedoraproject.org/rpms/mingw-gettext)
- [nettle and hogweed (libnettle-8, libhogweed-6)](https://src.fedoraproject.org/rpms/mingw-nettle)
- [LZ4 (liblz4)](https://src.fedoraproject.org/rpms/mingw-lz4)
- [libstoken (libstoken-1)](https://src.fedoraproject.org/rpms/mingw-stoken)
- [libtasn1 (libtasn1-6)](https://src.fedoraproject.org/rpms/mingw-libtasn1)
- [MinGW-w64 threading runtime (libwinpthread-1)](https://src.fedoraproject.org/rpms/mingw-winpthreads)
- [libxml2 (libxml2-2)](https://src.fedoraproject.org/rpms/mingw-libxml2)
- [zlib (zlib1)](https://src.fedoraproject.org/rpms/mingw-zlib)
