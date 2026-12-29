@echo off
chcp 65001 >nul
dotnet --version
dotnet publish -c Release -r win-x64 --self-contained true /p:PublishSingleFile=true /p:EnableCompressionInSingleFile=true /p:IncludeNativeLibrariesForSelfExtract=true -o "bin\Release\net11.0-windows\win-x64\publish-standalone"
echo.
echo 独立压缩单文件版输出目录（无需预装运行库）：bin\Release\net11.0-windows\win-x64\publish-standalone\
pause
