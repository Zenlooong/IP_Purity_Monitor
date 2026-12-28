@echo off
chcp 65001 >nul
dotnet --version
dotnet publish -c Release -r win-x64 --self-contained true /p:PublishSingleFile=true
echo.
echo 输出目录：bin\Release\net11.0-windows\win-x64\publish\
pause
