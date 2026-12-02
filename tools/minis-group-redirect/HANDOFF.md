# MinisPortableGroup 浏览器 v2 交接（2025-12-02）

## 当前状态（已验证可用）
- dylib 全链路已通：picker 对象替换（MPGFolderPicker 运行时子类）+ 自建浏览器 + delegate 回调 + security-scope hook 全部工作
- 用户实测截图确认：浏览器正常显示/导航/选择，唯一 blocker 是 app 自身校验"文件夹位于 Minis 自己的数据之内，无法挂载"
- 最新 dylib：tools/minis-group-redirect/MinisPortableGroup.dylib（114,672 字节，含 7 个生命周期 no-op）
- 签名流程：Minis-1.17-15-patched.ipa + dylib 注入 4 个二进制（Minis/MinisFileProvider/MinisShare/AgentWidgetExtension），LCSign Entitlements 已导入 MinisEntitlements.plist

## 已确定的方向（用户拍板）
**不绕 app 校验，按默认逻辑走**——完善浏览器，挂载点放在 app 容器之外。

## v2 要实现的事
1. **Files App 风格首页**：分组位置列表——"我的 iPhone > Minis"（Documents 根）+ "共享存储"（app group 容器根）。不做 iCloud Drive（无 entitlement 物理不可达）；其他 app 容器内核沙盒拒绝，做不了
2. **文件操作**：新建文件夹、移动、拷贝、重命名、删除（长按菜单）
3. **工作流**：Files App 放文件到 Documents → 浏览器内移动到共享存储 → 选共享存储里的文件夹挂载（路径在 app 容器外，应能通过校验）

## 开工前必做：校验逻辑验证（关键不确定点）
- "Minis 自己的数据"到底只算 app 容器还是连 group 容器也算——决定方案成败
- 报错文案"这个文件夹位于 Minis 自己的数据之内"在仓库源码中不存在（release 1.17 二进制与上游源码有差异）
- 验证方法：反汇编 Minis-1.17-15-unsigned.ipa 主二进制，找该校验的字符串引用和路径比对逻辑；或先做个最小测试版直接试 group 容器路径是否被拒
- 若 group 容器也被拒：备选方案是 /private/var 路径拼写绕过（/var 是 /private/var 的符号链接，前缀比对用错误拼写可绕过，但仍指向同一真实文件夹）

## 技术要点备忘
- picker 替换机制：mpgBrowserPickerClass() 运行时子类，init 用 UIViewController 的 initWithNibName:bundle: IMP 直接初始化跳过 picker 机制；7 个生命周期方法 no-op 防 _UIRemoteViewController 父类远程逻辑；delegate/allowsMultipleSelection 用 associated object 存储
- ARC 注意：mpPickerCopyHook/mpPickerTypesHook 作为 init 族 IMP，替换对象时须 mpgConsumeUnneeded 平衡引用计数
- group 容器路径：dylib 已重定向 group.com.openminis.app → group.fumeijun.top（SecTask 动态选择），浏览器直接用 NSFileManager containerURL 拿真实路径
- 编译：push 到 fork (cckyros/OpenMinis) 触发 GitHub Actions build-group-redirect.yml，macos-latest 约 5-10 分钟排队
- 排错：Compiled ARC 细节若出现偶发闪退，检查 init 族 hook 的 ns_returns_retained 标注
