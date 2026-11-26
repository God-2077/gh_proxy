@echo off
setlocal EnableExtensions

set "CXX=g++"
set "PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
set "CXXFLAGS=-std=c++17 -O2 -g -Wall -Wextra -I. -D_WIN32_WINNT=0x0A00 -DNOMINMAX -DWIN32_LEAN_AND_MEAN"
set "LDFLAGS=-lws2_32 -lsecur32 -lcrypt32 -ldnsapi -liphlpapi -ladvapi32 -lshell32 -lole32 -static -static-libgcc -static-libstdc++"
set "SRCS=src\app.cpp src\cert_store.cpp src\cli.cpp src\dns.cpp src\hosts.cpp src\http.cpp src\log.cpp src\main.cpp src\net.cpp src\proxy.cpp src\tls.cpp src\win_util.cpp"
set "LIBSRCS=src\app.cpp src\cert_store.cpp src\cli.cpp src\dns.cpp src\hosts.cpp src\http.cpp src\log.cpp src\net.cpp src\proxy.cpp src\tls.cpp src\win_util.cpp"

if /i "%1"=="clean" (
  if exist build\*.exe del /q build\*.exe
  if exist gh_proxy.exe del /q gh_proxy.exe
  if exist src\build_config.h del /q src\build_config.h
  echo cleaned
  exit /b 0
)

if not exist build mkdir build

echo [1/4] generating src\build_config.h
"%PS%" -NoProfile -ExecutionPolicy Bypass -File scripts\gen-build-config.ps1
if errorlevel 1 goto :fail

echo [2/4] building gh_proxy.exe
%CXX% %CXXFLAGS% %SRCS% -o gh_proxy.exe %LDFLAGS%
if errorlevel 1 goto :fail

echo [3/4] building tests/unit_tests.exe
if exist tests\unit_tests.cpp (
  %CXX% %CXXFLAGS% %LIBSRCS% tests\unit_tests.cpp -o build\unit_tests.exe %LDFLAGS%
  if errorlevel 1 goto :fail
)

echo [4/4] building tests/http_tests.exe
if exist tests\http_tests.cpp (
  %CXX% %CXXFLAGS% %LIBSRCS% tests\http_tests.cpp -o build\http_tests.exe %LDFLAGS%
  if errorlevel 1 goto :fail
)

echo build OK
exit /b 0

:fail
echo BUILD FAILED
exit /b 1
