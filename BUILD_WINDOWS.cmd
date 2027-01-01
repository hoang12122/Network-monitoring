@echo off
setlocal
pushd "%~dp0" || exit /b 1
set "MODE=%~1"
if not defined MODE set "MODE=full"
if /i "%MODE%"=="core" (set "MODE=core" & goto mode_ok)
if /i "%MODE%"=="full" (set "MODE=full" & goto mode_ok)
echo Usage: BUILD_WINDOWS.cmd [core^|full]
goto fail
:mode_ok
where cmake.exe >nul 2>nul || (echo CMake 3.21+ is required. & goto fail)
where git.exe >nul 2>nul || (echo Git is required for fetching Full dependencies. & goto fail)
set "PRESET=windows-%MODE%"
set "TOOLCHAIN="
if defined VCPKG_ROOT if exist "%VCPKG_ROOT%\scripts\buildsystems\vcpkg.cmake" set "TOOLCHAIN=%VCPKG_ROOT%\scripts\buildsystems\vcpkg.cmake"
if defined TOOLCHAIN (
  cmake --preset %PRESET% "-DCMAKE_TOOLCHAIN_FILE=%TOOLCHAIN%" -DVCPKG_TARGET_TRIPLET=x64-windows-static
) else (
  cmake --preset %PRESET%
)
if errorlevel 1 goto fail
cmake --build --preset %PRESET% || goto fail
ctest --preset %PRESET% || goto fail
"build\%PRESET%\Release\eye_horus.exe" --demo || goto fail
echo Build and automated tests passed for %MODE%. No hardware acceptance implied.
echo Application: build\%PRESET%\Release\eye_horus.exe
popd
exit /b 0
:fail
echo Build stopped. See errors above. Install Visual Studio 2022 Desktop development with C++, SQLite and OpenSSL SDKs. Use a fresh build directory after changing generator/toolchain.
popd
exit /b 1
