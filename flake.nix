{
  description = "nmap as a single self-contained binary";

  nixConfig = {
    extra-substituters = [ "https://unpins.cachix.org" ];
    extra-trusted-public-keys = [ "unpins.cachix.org-1:DDaShjbZ8VvcqxeTcAU3kV9vxZQBlyb7V/uLBHfTynI=" ];
  };

  inputs.unpins-lib.url = "github:unpins/nix-lib";

  # Native Linux/macOS comes from pkgsStatic.nmap with one dependency fix.
  # nixpkgs' liblinear only builds and installs a shared `liblinear.so.5`, so a
  # static link of `-llinear` finds no `.a` and the build fails before nmap is
  # reached. `liblinearStatic` compiles the objects through the `predict`/`train`
  # targets and archives them by hand (the Makefile has no `liblinear.a` target).
  # nmap's configure then links it statically (falling back to its own bundled,
  # identical copy if its link probe is unhappy). liblinear feeds nmap alone, so
  # the fix lives here, inline, rather than in nix-lib. postFixup is cleared
  # because its only content is a darwin `install_name_tool` call rewriting the
  # now-absent liblinear dylib.
  outputs = { self, unpins-lib }:
    let
      ulib = unpins-lib.lib;

      # Mount point of the embedded data tree. nmap composes every data path as
      # "<datadir>/<file>", so this is exactly the value NMAPDATADIR takes; the
      # VFS root itself is this plus the trailing slash.
      vfsRoot = "/__unpins_nmapdata__";

      # nmap's installed data tree, staged straight from the source tarball by
      # upstream's own install-nmap/install-nse file lists. It cannot come from
      # the build's $out: a self-fold ships the mega link, and the multicall
      # options only see a package set. The build diffs its own share/nmap
      # against this, so a file upstream adds to the install fails the build
      # instead of going missing from the binary.
      dataTree = pkgs: pkgs.buildPackages.runCommand "nmap-data" {
        inherit (pkgs.pkgsStatic.nmap) src;
      } ''
        tar xf "$src"
        cd nmap-*
        mkdir -p "$out/scripts" "$out/nselib"
        install -m644 docs/nmap.xsl docs/nmap.dtd nmap-services nmap-rpc \
          nmap-os-db nmap-service-probes nmap-protocols nmap-mac-prefixes \
          nse_main.lua "$out/"
        install -m644 scripts/script.db scripts/*.nse "$out/scripts/"
        install -m644 nselib/*.lua nselib/*.luadoc "$out/nselib/"
        find nselib/data -type f -exec install -Dm644 {} "$out/{}" \;
      '';

      # Carry nmap's data tree (nse_main.lua, the NSE scripts and nselib,
      # nmap-services, nmap-os-db, nmap-service-probes, nmap-mac-prefixes)
      # INSIDE the binary, served by the shared unpin-vfs core from the ZIP the
      # build appends at EOF. Without it nmap silently loses NSE, -sV, -O and
      # service names and degrades to a raw port scanner: `unpinEmbedWrap`
      # rebuilds $out from scratch and keeps only bin/ and share/man, so any
      # data tree left on disk is discarded by construction.
      #
      # Nothing in nmap's lookup path needs patching, and that is why this is
      # cheap. Every read of the tree goes through plain libc, which is exactly
      # the call set the VFS fronts: `file_is_readable` is stat+access
      # (nbase/nbase_misc.c), the databases are fopen (services.cc, protocols.cc,
      # osscan.cc, service_scan.cc, MACLookup.cc), NSE lists directories with
      # opendir/readdir (nse_fs.cc) and loads .nse/.lua through luaL_loadfile,
      # itself fopen. The single std::ifstream in the tree (nmap_dns.cc) reads
      # /etc/hosts -- a real system file, outside the mount.
      #
      # Reaching the mount is one build variable: NMAPDATADIR, set in
      # Makefile.in by vfs-datadir-and-link.patch (which hardcodes `vfsRoot`).
      # Pointing it at the mount leaves nmap's documented search order untouched -- --datadir,
      # $NMAPDIR, ~/.nmap, the exe dir, <exe>/../share/nmap, and only then the
      # embedded copy as the last resort. A user's own data files still win,
      # exactly as upstream documents.
      #
      # One thing in the tree must NOT come from the mount: the nmap.xsl an
      # `-oX` report names (xsl-skip-embedded-stylesheet.patch).
      injectVfs = pkgs: drv: drv.overrideAttrs (old:
        let
          lib = pkgs.lib;
          isDarwin = pkgs.stdenv.hostPlatform.isDarwin;
        in
        {
          patches = (old.patches or [ ]) ++ [
            ./vfs-datadir-and-link.patch
            ./xsl-skip-embedded-stylesheet.patch
            ./vfs-link-ncat-nping.patch
          ] ++ lib.optional (!isDarwin) ./vfs-link-external-liblua.patch;

          # The external liblua is linked by path (depArchives). Its row only:
          # liblua.a leaves out lua.c, the one user of readline.
          passthru = (old.passthru or { }) // {
            unpinComponents = lib.optional (!isDarwin)
              (let l = pkgs.pkgsStatic.lua5_4; in
                { inherit (l) pname version src; patches = l.patches or [ ]; license = l.meta.license;
                  linkedNames = [ "^[0-9a-z]{32}-${lib.escapeRegex l.name}$" ]; });
          };

          postPatch = (old.postPatch or "") + ''
            echo "==> inject unpin-vfs core (vfs.c + miniz.c)"
            cp ${ulib.vfsCore}/*.c ${ulib.vfsCore}/*.h .
          '';

          # Compiled after configure, not before: the VFS objects must exist by
          # the time anything links, and nothing here may perturb the conftest
          # links (they carry no vfs.o).
          #
          # 32-bit musl needs no special casing any more. It is _REDIR_TIME64,
          # so <sys/stat.h> asm-renames stat/lstat to __stat_time64/
          # __lstat_time64 and the program references THOSE -- which the shared
          # IR rename already maps onto unpinvfs_stat/lstat. The old
          # -DUNPIN_WRAP_TIME64 existed only to compile matching __wrap_ shims,
          # and there is no --wrap left to feed.
          preBuild = (old.preBuild or "") + ''
            echo "==> pre-compile the unpin-vfs objects"
            UNPIN_VFS_DEFS="-DUNPIN_VFS_DIRS -DUNPIN_VFS_SELF -DUNPIN_VFS_NOWRAP -DUNPIN_VFS_ROOT=\"${vfsRoot}/\""
            MINIZ_DEFS="-DMINIZ_USE_ZSTD -DMINIZ_NO_TIME -DMINIZ_NO_ARCHIVE_WRITING_APIS -DMINIZ_NO_ZLIB_APIS -DMINIZ_NO_ZLIB_COMPATIBLE_NAMES"
            $CC -O2 -c vfs.c        $UNPIN_VFS_DEFS $MINIZ_DEFS -o vfs.o
            $CC -O2 -c miniz.c      -D_GNU_SOURCE -w $MINIZ_DEFS -o miniz.o
            $CC -O2 -c unpin_zstd.c -D_GNU_SOURCE -w $MINIZ_DEFS -DUNPIN_ZSTD_VENDORED -o unpin_zstd.o
          '' + lib.optionalString (!isDarwin) ''
            echo "==> stage a rewritable copy of the EXTERNAL liblua"
            cp ${pkgs.pkgsStatic.lua5_4}/lib/liblua.a liblua_vfs.a
            chmod +w liblua_vfs.a
          '';

          # ONE binding, both platforms. -DUNPIN_VFS_NOWRAP names the
          # interceptors unpinvfs_*, and nix-lib's shared IR rename points
          # nmap's own libc file-op references at them. This replaces the old
          # --wrap (Linux) + -DUNPIN_VFS_DLSYM (darwin) split: both of those
          # bind the WHOLE link and so are not mega-safe, and the dlsym half
          # existed only because there was no IR pass within reach.
          #
          # Coverage differs in kind, and getting it wrong is not subtle:
          # --wrap resolved at the FINAL link and so reached every archive, the
          # store's included; the rename reaches exactly what is rewritten
          # below. nmap loads every .nse/.lua through luaL_loadfile, which lives
          # in liblua -- and on Linux liblua is the EXTERNAL lua-static, not the
          # bundled one darwin uses (--with-liblua=included). Leaving it out
          # builds clean and then dies at runtime with "could not load
          # nse_main.lua", so preBuild stages a writable copy ahead of -llua on
          # the link line and the archive loop below rewrites it.
          postBuild = (old.postBuild or "") + ''
            ${ulib.vfsBindFns {
                syms = [ "open" "fopen" "stat" "lstat" "access"
                         "opendir" "readdir" "closedir" ];
              }}
            ${ulib.vfsBindArchiveFns}
            MT=${ulib.unpinToolchain pkgs.stdenv.buildPlatform.system}/bin/llvm
            echo "==> bind the VFS: rename nmap's libc file-op refs in the IR"
            # NOT the VFS objects themselves -- vfs.c calls the genuine libc, so
            # renaming its references would make each shim call itself.
            for o in $(find . -name '*.o'); do
              case "$(basename "$o")" in vfs.o|miniz.o|unpin_zstd.o) continue ;; esac
              isbc "$o" && bcrewrite "$o"
            done
            for a in $(find . -name '*.a'); do
              [ -n "$($MT ar t "$a" 2>/dev/null | head -1)" ] || continue
              bcrewriteArchive "$a"
            done
            echo "==> relink the three programs against the rewritten objects"
            rm -f nmap ncat/ncat nping/nping
            make $makeFlags -j''${NIX_BUILD_CORES:-1} nmap
            make $makeFlags -C ncat ncat
            make $makeFlags -C nping nping
          '';
        });
    in
    unpins-lib.lib.mkStandaloneFlake {
      inherit self;
      dnsFallback = true; # resolves hostnames; opt into the Android DNS fallback
      name = "nmap";
      # Since 7.95 nmap is under the Nmap Public Source License, which its §2
      # forbids calling GPL (nixpkgs' GPL-2.0-only is wrong). No SPDX id yet.
      license = "LicenseRef-NPSL-0.95";
      # `--version` was a tautology: it never opens the data tree, so it stayed
      # green through the whole window in which the shipped binary had no NSE
      # at all. `--script-help` is the cheapest call that actually exercises
      # the embedded tree end to end -- it loads nse_main.lua, walks scripts/
      # and pulls nselib modules, and fails if any of that is unreachable.
      # The pattern deliberately does not mention the binary name: the smoke
      # job runs the artifact under a renamed path on some targets.
      smoke = [ "--script-help=http-git" ];
      smokePattern = "^Categories: ";
      # Build via the unpin-llvm engine so nmap links the same engine-built
      # openssl/zlib/… closure the rest of the catalog does.
      engine = "unpin-llvm";
      # nmap's tree also builds Ncat and Nping; the engine folds the three into
      # the one binary. Bare `nmap` stays nmap.
      multicall = {
        programs = [ { name = "nmap"; } { name = "ncat"; } { name = "nping"; } ];
        # nmap and nping are C++; the mega link needs the C++ runtime.
        requires.cxx = true;
        # Off darwin ncat links the external lua-static, which the fold's
        # auto-derived dependencies miss (nmap passes it by --with-liblua, not
        # buildInputs). Darwin builds the bundled liblua into the tree.
        depArchives = pkgs: pkgs.lib.optional (!pkgs.stdenv.hostPlatform.isDarwin)
          "${pkgs.pkgsStatic.lua5_4}/lib/liblua.a";
        # The data tree rides the binary (see `injectVfs`). Up to v7.99-1 it
        # was a separate release asset instead, which is why that one version
        # installs as a port scanner with no NSE.
        runtimeDataRoot = dataTree;
        # Dead store-path strings that survive in the static binary, scrubbed
        # to keep the 0-external-ref invariant: liblua's compiled-in
        # LUA_PATH_DEFAULT/LUA_CPATH_DEFAULT (nmap runs its own bundled nselib,
        # and a static binary can never dlopen a Lua C module) and ncat's
        # NCAT_DATADIR, the directory of the CA bundle it ships. ncat treats
        # that bundle as optional and verifies against the system CAs it
        # finds through openssl's defaults either way.
        removeReferences = [ "lua-static" "nmap-static" ];
      };

      build = pkgs:
        let
          liblinearStatic = pkgs.pkgsStatic.liblinear.overrideAttrs (_: {
            # Build the objects (via predict/train) then archive them: this
            # liblinear release ships no `liblinear.a` make target, only the
            # shared `lib` target musl-static can't link.
            buildFlags = [ "predict" "train" ];
            postBuild = ''
              $AR rcs liblinear.a linear.o newton.o blas/*.o
            '';
            installPhase = ''
              runHook preInstall
              install -Dm644 liblinear.a $out/lib/liblinear.a
              install -D train $bin/bin/liblinear-train
              install -D predict $bin/bin/liblinear-predict
              install -Dm444 -t $dev/include linear.h
              runHook postInstall
            '';
          });
          isDarwin = pkgs.pkgsStatic.stdenv.hostPlatform.isDarwin;
        in
        injectVfs pkgs
        ((pkgs.pkgsStatic.nmap.override { liblinear = liblinearStatic; }).overrideAttrs (oa: {
          # On darwin only, force nmap's *bundled* liblua (statically linked).
          # nixpkgs' `pkgsStatic.lua` on darwin installs just a shared
          # `liblua.5.4.7.dylib` with no static archive, so the default
          # `--with-liblua=${lua5_4}` links it dynamically and the binary ends
          # up with a /nix/store dylib load command that fails the darwin
          # system-lib allow-list. The included liblua compiles into a
          # `liblua.a` and links statically, leaving only /usr/lib system libs.
          # Linux and the musl crosses keep the external lua-static (it ships a
          # real `liblua.a`), so the darwin-only flag never reaches them.
          configureFlags = oa.configureFlags ++ pkgs.lib.optionals isDarwin [
              "--with-liblua=included"
              # Force the bundled sub-libs (libdnet-stripped, libpcap, libssh2,
              # libz — all pulled in via AC_CONFIG_SUBDIRS, so this arg is
              # forwarded to each) to build static-only on darwin. Under the
              # engine the linker is ld64.lld, whose `--version` advertises
              # "compatible with GNU linkers"; libtool's GNU-ld probe trips on
              # that and emits ELF `-Wl,-soname` for shared libs, which ld64
              # rejects ("unknown argument '-soname'"). We only ever link the
              # static archives anyway, so skip the broken shared build. Use the
              # `--enable-shared=no` spelling (not `--disable-shared`, which
              # mkStandaloneFlake's filterEnableStaticOnDarwin strips on darwin
              # to dodge the `--enable-static → LDFLAGS=-static` probe breakage).
              # Linux keeps building the shared libs (ld/lld there accept
              # -soname), so this stays darwin-only.
              "--enable-shared=no"
            ];
          patches = (oa.patches or [ ]) ++ [ ./libdnet-pf-packet-probe.patch ]
            ++ pkgs.lib.optional isDarwin ./liblua-ar-operation.patch;
          # nixpkgs' nmap hardcodes `CC=<prefix>gcc` in makeFlags whenever
          # build≠host (always true under pkgsStatic). The unpin-llvm engine is
          # clang-only on *every* target — there is no `<prefix>gcc` — so every
          # sub-make would die with "command not found" (Error 127). Append the
          # generic `<prefix>cc` (the engine clang wrapper, present on all
          # platforms); the later make-command-line assignment wins.
          makeFlags = (oa.makeFlags or [ ])
            ++ [ "CC=${pkgs.pkgsStatic.stdenv.cc.targetPrefix}cc" ];
          postFixup = "";
          # The tree the binary carries is `dataTree`, not this install.
          postInstall = (oa.postInstall or "") + ''
            diff -r "$out/share/nmap" ${dataTree pkgs} \
              || { echo "share/nmap differs from dataTree: update its file lists" >&2; exit 1; }
          '';
          # The NSE engine has unit tests of its own and they run offline
          # (`--script=unittest`, upstream's own `check-nse`). What they do NOT
          # do is fail: the script hands its result back as text and nmap exits
          # 0 either way, so `make check-nse` is green even when every test
          # fails — hence the explicit match on the output. The other halves of
          # upstream's `make check` are left out: `check-nsock` and `check-nmap`
          # link test programs of their own, and those link lines carry none of
          # the VFS objects, so the shared IR rename leaves them with an
          # undefined `unpinvfs_open`. The smoke gate covers the complementary
          # half — it reads a script out of the embedded tree.
          doCheck = pkgs.pkgsStatic.stdenv.buildPlatform.canExecute
            pkgs.pkgsStatic.stdenv.hostPlatform;
          checkPhase = ''
            runHook preCheck
            __nse=$(./nmap --datadir . --script=unittest --script-args=unittest.run 2>&1)
            printf '%s\n' "$__nse"
            case "$__nse" in
              *"All tests passed"*) ;;
              *) echo "NSE unit tests did not report success" >&2; exit 1 ;;
            esac
            runHook postCheck
          '';
        }
        // pkgs.lib.optionalAttrs isDarwin {
          # nmap is C++; on darwin the link otherwise imports the dynamic
          # /usr/lib/libc++.1.dylib, which action-build's darwin allow-list
          # rejects (only libSystem + libobjc + declared frameworks are allowed;
          # libc++ *can* be linked statically, so it must be).
          #
          # There used to be a shim here exposing nixpkgs' static libc++.a as
          # libc++.a/libstdc++.a/libc++abi.a on a -L dir. Under the engine that
          # is the wrong archive: `libcxx` is excluded from the engine's stdenv
          # swap — measured, the engine scope's libcxx is not engine-built
          # either, and it cannot be, since the engine's clang needs a libc++
          # before it can build one — so clang++ compiled against the libc++
          # headers in its own sysroot and then linked a differently-built
          # archive over them. It links its own, statically; the allow-list gate
          # fails the build if that ever stops being true.
          # -search_paths_first stays: it governs how ld64 resolves -l for the
          # other libraries too.
          preConfigure = (oa.preConfigure or "") + ''
            export LDFLAGS="-Wl,-search_paths_first ''${LDFLAGS:-}"
          '';
        }));
    };
}
