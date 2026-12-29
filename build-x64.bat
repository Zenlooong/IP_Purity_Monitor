@echo off
chcp 65001 >nul
dotnet --version
dotnet publish -c Release -r win-x64 --self-contained false /p:PublishSingleFile=true
echo.
echo 轻量版输出目录（需已安装 .NET 11 Desktop Runtime）：bin\Release\net11.0-windows\win-x64\publish\
pause
