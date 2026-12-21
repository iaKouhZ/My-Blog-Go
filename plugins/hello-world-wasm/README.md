# Hello World (Wasm)

零能力 L3 示例，源码在 `sdk/assemblyscript/examples/hello-world.ts`。启用方式：后台「插件」上传由本目录打包的 zip，核对空能力清单并重验当前密码；默认 `require_signed_packages=1` 时仅接受由受信 Ed25519 公钥对应私钥签名的包。

输出仅为 `front_footer` 钩子返回的、经内核白名单消毒的静态问候片段；不访问网络、存储或时钟。
