# 发布方签名与验证

这份说明供在专用构建机上制作桌面安装包的发布方使用。请从对应版本的 Git 标签检出完整源码，Local 和 Team ZIP 仅面向运行与部署。没有发行身份时，默认构建保持 Windows 未签名和 macOS 临时签名。安装包通过功能测试不代表已获得第三方签名、公证或企业准入。

## macOS

1. 准备隔离构建机。由组织管理员预置有效的 Developer ID Application 身份和私钥访问权限。不要把证书、私钥、口令或钥匙串写入仓库。
2. 在当前构建进程中将 `TRACELENS_MAC_SIGN_IDENTITY` 设为完整的 Developer ID Application 身份名称。仅在明确授权并允许访问时间戳服务时使用。按 [桌面构建流程](https://github.com/GuoyuanSen/tracelens/blob/main/.github/workflows/desktop.yml) 生成图标后运行 `python -m PyInstaller --noconfirm --clean desktop/TraceLens.spec`。指定身份后由 [PyInstaller 的 macOS 签名过程](https://pyinstaller.org/en/stable/feature-notes.html#macos-binary-code-signing) 处理二进制和应用包。
3. 运行 `python desktop/check_distribution.py --help`，按[可靠性验收](reliability.md)核对应用包、团队标识与系统分发策略。签名检查失败时停止发布，不能用临时签名替代发行签名。
4. 需要 Apple 公证时，由获授权的发布人员按 [Apple 公证流程](https://developer.apple.com/documentation/security/customizing-the-notarization-workflow) 单独提交并核对结果。默认流程不向 Apple 提交应用。签名、公证、系统放行是独立检查项。

## Windows

在组织批准的 Windows 构建环境中安装 Windows SDK，按 [Microsoft SignTool 文档](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool) 配置签名证书与可用的时间戳服务。签名证书保留在当前用户的证书存储中。

1. 用 PyInstaller 构建后，调用 `python desktop/sign_windows.py app --tool "<SDK 中 signtool.exe 的绝对路径>" --thumbprint "<证书指纹>" --timestamp "<获批 HTTPS 时间戳地址>"`。默认只显示针对 TraceLens.exe 和 TraceLens-MCP.exe 的计划。
2. 经批准后用相同参数加 `--apply`，签名工具将原地更新文件并联系时间戳服务。每个文件签名后立即验证。指纹仅用于选择证书，文件和时间戳均使用 SHA-256。
3. 将通过检查的文件打入安装包。将阶段 `app` 改为 `installer`，先预览再签名验证当前版本的安装程序。在干净系统上重新安装并运行启动、MCP 和卸载检查。

签名会改变文件摘要。发布方应以最终分发文件计算 SHA-256，并逐个与下载文件比对。没有获批证书时请明确标注实际签名状态。
