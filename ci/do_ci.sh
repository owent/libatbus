#!/bin/bash
# Copyright 2026 atframework

cd "$(cd "$(dirname $0)" && pwd)/.."
PROJECT_DIR="$(pwd)"

set -ex

if [[ -z "$CONFIGURATION" ]]; then
  CONFIGURATION=RelWithDebInfo
fi

if [[ "x$USE_CC" == "xclang-latest" ]]; then
  echo '#include <iostream>
  int main() { std::cout<<"Hello"; }' >test-libc++.cpp
  SELECT_CLANG_VERSION=""
  SELECT_CLANG_HAS_LIBCXX=1
  clang -x c++ -stdlib=libc++ test-libc++.cpp -lc++ -lc++abi || SELECT_CLANG_HAS_LIBCXX=0
  if [[ $SELECT_CLANG_HAS_LIBCXX -eq 0 ]]; then
    CURRENT_CLANG_VERSION=$(clang -x c /dev/null -dM -E | grep __clang_major__ | awk '{print $NF}')
    for ((i = $CURRENT_CLANG_VERSION + 5; $i >= $CURRENT_CLANG_VERSION; --i)); do
      SELECT_CLANG_HAS_LIBCXX=1
      SELECT_CLANG_VERSION="-$i"
      clang$SELECT_CLANG_VERSION -x c++ -stdlib=libc++ test-libc++.cpp -lc++ -lc++abi || SELECT_CLANG_HAS_LIBCXX=0
      if [[ $SELECT_CLANG_HAS_LIBCXX -eq 1 ]]; then
        break
      fi
    done
  fi
  SELECT_CLANGPP_BIN=clang++$SELECT_CLANG_VERSION
  LINK_CLANGPP_BIN=0
  which $SELECT_CLANGPP_BIN || LINK_CLANGPP_BIN=1
  if [[ $LINK_CLANGPP_BIN -eq 1 ]]; then
    mkdir -p .local/bin
    ln -s "$(which "clang$SELECT_CLANG_VERSION")" "$PWD/.local/bin/clang++$SELECT_CLANG_VERSION"
    export PATH="$PWD/.local/bin:$PATH"
  fi
  export USE_CC=clang$SELECT_CLANG_VERSION
elif [[ "x$USE_CC" == "xgcc-latest" ]]; then
  CURRENT_GCC_VERSION=$(gcc -x c /dev/null -dM -E | grep __GNUC__ | awk '{print $NF}')
  echo '#include <iostream>
  int main() { std::cout<<"Hello"; }' >test-gcc-version.cpp
  let LAST_GCC_VERSION=$CURRENT_GCC_VERSION+10
  for ((i = $CURRENT_GCC_VERSION; $i <= $LAST_GCC_VERSION; ++i)); do
    TEST_GCC_VERSION=1
    g++-$i -x c++ test-gcc-version.cpp || TEST_GCC_VERSION=0
    if [[ $TEST_GCC_VERSION -eq 0 ]]; then
      break
    fi
    CURRENT_GCC_VERSION=$i
  done
  export USE_CC=gcc-$CURRENT_GCC_VERSION
  echo "Using $USE_CC"
fi

setup_clang_sanitizer_runtime_env() {
  local SAN_CC="$1"
  if [[ "x${SAN_CC:0:5}" != "xclang" ]]; then
    return 0
  fi
  local SAN_CXX="${SAN_CC/clang/clang++}"
  local SAN_RUNTIME_DIR=""
  local SAN_LIB=""
  local SAN_LIB_PATH=""
  for SAN_LIB in libclang_rt.asan.so "libclang_rt.asan-$(uname -m).so"; do
    SAN_LIB_PATH="$("$SAN_CXX" -print-file-name="$SAN_LIB" 2>/dev/null || true)"
    if [[ -n "$SAN_LIB_PATH" && -f "$SAN_LIB_PATH" ]]; then
      SAN_RUNTIME_DIR="$(dirname "$SAN_LIB_PATH")"
      break
    fi
  done
  if [[ -z "$SAN_RUNTIME_DIR" ]]; then
    local SAN_RESOURCE_DIR="$("$SAN_CXX" -print-resource-dir 2>/dev/null || true)"
    if [[ -n "$SAN_RESOURCE_DIR" ]]; then
      local SAN_FOUND_SO="$(find "$SAN_RESOURCE_DIR" -maxdepth 3 -name 'libclang_rt.asan*.so*' -print -quit 2>/dev/null || true)"
      if [[ -n "$SAN_FOUND_SO" ]]; then
        SAN_RUNTIME_DIR="$(dirname "$SAN_FOUND_SO")"
      fi
    fi
  fi
  if [[ -z "$SAN_RUNTIME_DIR" ]]; then
    local SAN_CANDIDATE=""
    for SAN_CANDIDATE in \
      "$("$SAN_CXX" -print-runtime-dir 2>/dev/null || true)" \
      "$("$SAN_CXX" -print-resource-dir 2>/dev/null || true)/lib/linux"; do
      if [[ -n "$SAN_CANDIDATE" && -d "$SAN_CANDIDATE" ]]; then
        SAN_RUNTIME_DIR="$SAN_CANDIDATE"
        break
      fi
    done
  fi
  if [[ -n "$SAN_RUNTIME_DIR" && -d "$SAN_RUNTIME_DIR" ]]; then
    echo "Resolved Clang sanitizer runtime dir: $SAN_RUNTIME_DIR"
    export LD_LIBRARY_PATH="$SAN_RUNTIME_DIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
  fi
}

if [[ "$1" == "format" ]]; then
  python3 -m pip install --user -r ./ci/requirements.txt
  export PATH="$HOME/.local/bin:$PATH"
  bash ./ci/format.sh
  CHANGED="$(git -c core.autocrlf=true ls-files --modified)"
  if [[ ! -z "$CHANGED" ]]; then
    echo "The following files have changes:"
    echo "$CHANGED"
    git diff
    # exit 1 ; # Just warning, some versions of clang-format have different default style for unsupport syntax
  fi
  exit 0
elif [[ "$1" == "coverage" ]]; then
  CONFIGURATION=Debug
  CRYPTO_OPTIONS="-DATFRAMEWORK_CMAKE_TOOLSET_THIRD_PARTY_CRYPTO_USE_OPENSSL=ON"
  bash cmake_dev.sh -lus -b $CONFIGURATION -r build_jobs_coverage_prepare -c $USE_CC -- $CRYPTO_OPTIONS \
    -DATBUS_MACRO_ABORT_ON_PROTECTED_ERROR=ON "-DATFRAMEWORK_CMAKE_TOOLSET_THIRD_PARTY_LOW_MEMORY_MODE=ON"
  bash cmake_dev.sh -lus -b $CONFIGURATION -r build_jobs_coverage -c $USE_CC -- $CRYPTO_OPTIONS "-DCMAKE_C_FLAGS=$GCOV_FLAGS" "-DCMAKE_CXX_FLAGS=$GCOV_FLAGS" \
    "-DCMAKE_EXE_LINKER_FLAGS=$GCOV_FLAGS" -DATBUS_MACRO_ABORT_ON_PROTECTED_ERROR=ON "-DATFRAMEWORK_CMAKE_TOOLSET_THIRD_PARTY_LOW_MEMORY_MODE=ON"
  cd build_jobs_coverage
  cmake --build . -j --config $CONFIGURATION || cmake --build . --config $CONFIGURATION
  ctest -VV . -C $CONFIGURATION -L libatbus.unit_test
  timeout 5s ./tools/benchmark_shm_channel_recv 12345679 1024 4194304 >recv.log 2>&1 &
  timeout 6s ./tools/benchmark_shm_channel_send 12345679 1024 4194304 >send.log 2>&1 || true
  ./tools/show_shm_channel 12345679 1 16 >/dev/null || true
  lcov --directory $PWD --capture --output-file coverage-full.info --ignore-errors gcov --rc geninfo_unexecuted_blocks=1
  lcov --remove coverage-full.info \
    '*/sample/*' '*/test/*' '*/tools/*' '*/third_party/*' \
    --output-file coverage.info --ignore-errors unused
elif [[ "$1" == "asan" ]] || [[ "$1" == "asan.prepare" ]] || [[ "$1" == "asan.test" ]]; then
  CONFIGURATION=RelWithDebInfo
  ASAN_CC="${USE_CC:-clang}"
  ASAN_SSL_TAG="${USE_SSL:-openssl}"
  CRYPTO_OPTIONS=("-DATFRAMEWORK_CMAKE_TOOLSET_THIRD_PARTY_CRYPTO_USE_OPENSSL=ON")
  if [[ "x$ASAN_SSL_TAG" == "xlibressl" ]]; then
    CRYPTO_OPTIONS=("-DATFRAMEWORK_CMAKE_TOOLSET_THIRD_PARTY_CRYPTO_USE_LIBRESSL=ON")
  elif [[ "x$ASAN_SSL_TAG" == "xboringssl" ]]; then
    CRYPTO_OPTIONS=("-DATFRAMEWORK_CMAKE_TOOLSET_THIRD_PARTY_CRYPTO_USE_BORINGSSL=ON" "-DATFRAMEWORK_UTILS_ENABLE_LIBUUID=OFF")
  elif [[ "x$ASAN_SSL_TAG" == "xmbedtls" ]]; then
    CRYPTO_OPTIONS=("-DATFRAMEWORK_CMAKE_TOOLSET_THIRD_PARTY_CRYPTO_USE_MBEDTLS=ON" "-DATFRAMEWORK_UTILS_ENABLE_LIBUUID=OFF")
  fi

  ASAN_THIRD_PARTY_INSTALL_DIR="$PROJECT_DIR/third_party/install/asan-${ASAN_CC}-${ASAN_SSL_TAG}"
  ASAN_COMMON_OPTIONS=(
    "${CRYPTO_OPTIONS[@]}"
    "-DBUILD_SHARED_LIBS=OFF"
    "-DATFRAMEWORK_UTILS_LIBUNWIND_ENABLED=OFF"
    "-DATBUS_MACRO_ABORT_ON_PROTECTED_ERROR=ON"
    "-DPROJECT_THIRD_PARTY_INSTALL_DIR=$ASAN_THIRD_PARTY_INSTALL_DIR"
    "-DPROJECT_THIRD_PARTY_HOST_INSTALL_DIR=$ASAN_THIRD_PARTY_INSTALL_DIR"
    "-DATFRAMEWORK_CMAKE_TOOLSET_THIRD_PARTY_LOW_MEMORY_MODE=ON"
  )
  # Put -fsanitize=address first as a standalone flag so cmake-toolset detects the ASan target and sets runtime link flags.
  # Keep Protobuf ClassData/TcParseTable and Abseil SwissTable ABI aligned with Stage-1 non-ASan prebuilt static libraries.
  ASAN_COMPILE_FLAGS="-fsanitize=address -fsanitize=undefined -fno-omit-frame-pointer -DPROTOBUF_MESSAGE_GLOBALS_TEMPORARY_OPTOUT -DNDEBUG_SANITIZER"
  ASAN_LINK_FLAGS="-fsanitize=address -fsanitize=undefined"

  if [[ "$1" == "asan" ]] || [[ "$1" == "asan.prepare" ]]; then
    # Stage 1: prepare third-party libraries cleanly (reused from cache when available).
    bash cmake_dev.sh -lus -b $CONFIGURATION -r build_jobs_asan_prepare -c "$ASAN_CC" -- "${ASAN_COMMON_OPTIONS[@]}"
  fi

  if [[ "$1" == "asan" ]] || [[ "$1" == "asan.test" ]]; then
    # Stage 2: configure and build libatbus and tests/samples/tools with ASan (including LSan) and UBSan.
    bash cmake_dev.sh -lus -b $CONFIGURATION -r build_jobs_asan -c "$ASAN_CC" -- "${ASAN_COMMON_OPTIONS[@]}" \
      "-DCMAKE_C_FLAGS=$ASAN_COMPILE_FLAGS" \
      "-DCMAKE_CXX_FLAGS=$ASAN_COMPILE_FLAGS" \
      "-DCMAKE_EXE_LINKER_FLAGS=$ASAN_LINK_FLAGS" \
      "-DCMAKE_SHARED_LINKER_FLAGS=$ASAN_LINK_FLAGS"

    cd build_jobs_asan
    cmake --build . -j --config $CONFIGURATION || cmake --build . --config $CONFIGURATION

    for THIRD_PARTY_LIB_DIR in "$ASAN_THIRD_PARTY_INSTALL_DIR/lib" "$ASAN_THIRD_PARTY_INSTALL_DIR/lib64"; do
      if [[ -d "$THIRD_PARTY_LIB_DIR" ]]; then
        export LD_LIBRARY_PATH="$THIRD_PARTY_LIB_DIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
      fi
    done

    setup_clang_sanitizer_runtime_env "$ASAN_CC"

    # Disable container-overflow false positives across non-ASan prebuilt C++ third-party libraries (protobuf/abseil).
    export ASAN_OPTIONS="detect_leaks=1:halt_on_error=1:strict_string_checks=1:detect_stack_use_after_return=1:check_initialization_order=1:detect_container_overflow=0"
    export LSAN_OPTIONS="print_suppressions=0"
    export UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1"
    ctest -VV . -C $CONFIGURATION -L libatbus.unit_test
  fi
elif [[ "$1" == "codeql.configure" ]]; then
  CONFIGURATION=Debug
  vcpkg install --triplet=$VCPKG_TARGET_TRIPLET fmt openssl libuv
  CRYPTO_OPTIONS="-DATFRAMEWORK_CMAKE_TOOLSET_THIRD_PARTY_CRYPTO_USE_OPENSSL=ON"
  bash cmake_dev.sh -lus -b $CONFIGURATION -r build_jobs_coverage_prepare -c $USE_CC -- $CRYPTO_OPTIONS -DCMAKE_TOOLCHAIN_FILE=$VCPKG_INSTALLATION_ROOT/scripts/buildsystems/vcpkg.cmake \
    -DVCPKG_TARGET_TRIPLET=$VCPKG_TARGET_TRIPLET -DATBUS_MACRO_ABORT_ON_PROTECTED_ERROR=ON "-DATFRAMEWORK_CMAKE_TOOLSET_THIRD_PARTY_LOW_MEMORY_MODE=ON"
  bash cmake_dev.sh -lus -b $CONFIGURATION -r build_jobs_coverage -c $USE_CC -- $CRYPTO_OPTIONS "-DCMAKE_C_FLAGS=$GCOV_FLAGS" "-DCMAKE_CXX_FLAGS=$GCOV_FLAGS" \
    "-DCMAKE_EXE_LINKER_FLAGS=$GCOV_FLAGS" -DCMAKE_TOOLCHAIN_FILE=$VCPKG_INSTALLATION_ROOT/scripts/buildsystems/vcpkg.cmake \
    -DVCPKG_TARGET_TRIPLET=$VCPKG_TARGET_TRIPLET -DATBUS_MACRO_ABORT_ON_PROTECTED_ERROR=ON "-DATFRAMEWORK_CMAKE_TOOLSET_THIRD_PARTY_LOW_MEMORY_MODE=ON"
elif [[ "$1" == "codeql.build" ]]; then
  CONFIGURATION=Debug
  cd build_jobs_coverage
  cmake --build . -j --config $CONFIGURATION || cmake --build . --config $CONFIGURATION
  ctest -VV . -C $CONFIGURATION -L libatbus.unit_test
  timeout 5s ./tools/benchmark_shm_channel_recv 12345679 1024 4194304 >recv.log 2>&1 &
  timeout 6s ./tools/benchmark_shm_channel_send 12345679 1024 4194304 >send.log 2>&1 || true
  ./tools/show_shm_channel 12345679 1 16 >/dev/null || true
elif [[ "$1" == "ssl.openssl" ]]; then
  CRYPTO_OPTIONS="-DATFRAMEWORK_CMAKE_TOOLSET_THIRD_PARTY_CRYPTO_USE_OPENSSL=ON"
  vcpkg install --triplet=$VCPKG_TARGET_TRIPLET fmt openssl libuv
  bash cmake_dev.sh -lus -b $CONFIGURATION -r build_jobs_ci -c $USE_CC -- $CRYPTO_OPTIONS -DVCPKG_TARGET_TRIPLET=$VCPKG_TARGET_TRIPLET \
    -DCMAKE_TOOLCHAIN_FILE=$VCPKG_INSTALLATION_ROOT/scripts/buildsystems/vcpkg.cmake -DATBUS_MACRO_ABORT_ON_PROTECTED_ERROR=ON \
    "-DATFRAMEWORK_CMAKE_TOOLSET_THIRD_PARTY_LOW_MEMORY_MODE=ON"
  cd build_jobs_ci
  cmake --build . -j --config $CONFIGURATION || cmake --build . --config $CONFIGURATION
  ctest -VV . -C $CONFIGURATION -L libatbus.unit_test
elif [[ "$1" == "gcc.legacy.test" ]]; then
  bash cmake_dev.sh -lus -b $CONFIGURATION -r build_jobs_ci -c $USE_CC -- "-DATFRAMEWORK_CMAKE_TOOLSET_THIRD_PARTY_LOW_MEMORY_MODE=ON"
  cd build_jobs_ci
  cmake --build . -j --config $CONFIGURATION || cmake --build . --config $CONFIGURATION
  ctest -VV . -C $CONFIGURATION -L libatbus.unit_test
elif [[ "$1" == "clang.test" ]]; then
  CRYPTO_OPTIONS="-DATFRAMEWORK_CMAKE_TOOLSET_THIRD_PARTY_CRYPTO_USE_OPENSSL=ON"
  bash cmake_dev.sh -lus -b $CONFIGURATION -r build_jobs_ci -c $USE_CC -- $CRYPTO_OPTIONS -DATBUS_MACRO_ABORT_ON_PROTECTED_ERROR=ON \
    "-DATFRAMEWORK_CMAKE_TOOLSET_THIRD_PARTY_LOW_MEMORY_MODE=ON"
  cd build_jobs_ci
  cmake --build . -j --config $CONFIGURATION || cmake --build . --config $CONFIGURATION
  ctest -VV . -C $CONFIGURATION -L libatbus.unit_test
elif [[ "$1" == "msys2.mingw.test" ]]; then
  pacman -S --needed --noconfirm mingw-w64-x86_64-cmake mingw-w64-x86_64-make \
    mingw-w64-x86_64-curl mingw-w64-x86_64-wget mingw-w64-x86_64-perl \
    mingw-w64-x86_64-git-lfs mingw-w64-x86_64-toolchain mingw-w64-x86_64-libtool \
    mingw-w64-x86_64-python mingw-w64-x86_64-python-pip mingw-w64-x86_64-python-setuptools || true
  echo "PATH=$PATH"
  # git config --global http.sslBackend openssl || true
  # pacman -S --needed --noconfirm mingw-w64-x86_64-protobuf
  mkdir -p build_jobs_ci
  cd build_jobs_ci
  cmake .. -G 'MinGW Makefiles' "-DBUILD_SHARED_LIBS=$BUILD_SHARED_LIBS" -DCMAKE_BUILD_TYPE=$CONFIGURATION -DPROJECT_ENABLE_UNITTEST=ON \
    -DPROJECT_ENABLE_SAMPLE=ON -DPROJECT_ENABLE_TOOLS=ON -DATBUS_MACRO_ABORT_ON_PROTECTED_ERROR=ON \
    -DATFRAMEWORK_CMAKE_TOOLSET_THIRD_PARTY_PROTOBUF_ALLOW_SHARED_LIBS=OFF \
    "-DATFRAMEWORK_CMAKE_TOOLSET_THIRD_PARTY_LOW_MEMORY_MODE=ON"
  cmake --build . -j --config $CONFIGURATION || cmake --build . --config $CONFIGURATION
  # for EXT_PATH in $(find ../third_party/install/ -name "*.dll" | xargs dirname | sort -u); do
  #   export PATH="$PWD/$EXT_PATH:$PATH"
  # done
  # ctest -VV . -C $CONFIGURATION -L libatbus.unit_test
elif [[ "$1" == "clang-tidy" ]]; then
  CRYPTO_OPTIONS="-DATFRAMEWORK_CMAKE_TOOLSET_THIRD_PARTY_CRYPTO_USE_OPENSSL=ON"
  bash cmake_dev.sh -t -u -b RelWithDebInfo -r build_jobs_clang_tidy -c "${USE_CC:-clang}" -- $CRYPTO_OPTIONS \
    -DATBUS_MACRO_ABORT_ON_PROTECTED_ERROR=ON "-DATFRAMEWORK_CMAKE_TOOLSET_THIRD_PARTY_LOW_MEMORY_MODE=ON"
  cd build_jobs_clang_tidy
  cmake --build . -j --config $CONFIGURATION 2>&1 | tee clang-tidy.log || cmake --build . --config $CONFIGURATION 2>&1 | tee clang-tidy.log
elif [[ "$1" == "iwyu" ]]; then
  CRYPTO_OPTIONS="-DATFRAMEWORK_CMAKE_TOOLSET_THIRD_PARTY_CRYPTO_USE_OPENSSL=ON"
  IWYU_OPTIONS="-DCMAKE_CXX_INCLUDE_WHAT_YOU_USE=include-what-you-use"
  bash cmake_dev.sh -u -b RelWithDebInfo -r build_jobs_iwyu -c "${USE_CC:-clang}" -- $CRYPTO_OPTIONS $IWYU_OPTIONS \
    -DATBUS_MACRO_ABORT_ON_PROTECTED_ERROR=ON "-DATFRAMEWORK_CMAKE_TOOLSET_THIRD_PARTY_LOW_MEMORY_MODE=ON"
  cd build_jobs_iwyu
  cmake --build . -j --config $CONFIGURATION 2>&1 | tee iwyu.log || cmake --build . --config $CONFIGURATION 2>&1 | tee iwyu.log
fi

