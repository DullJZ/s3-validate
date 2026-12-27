# s3-validate

中文 | [English](README.md)

`s3-validate` 是一个轻量级的 Golang 包，用于在服务端校验使用 AWS Signature Version 4 签名的 S3 请求。它同时支持基于请求头的签名与预签名 URL，适合需要验证客户端发起上传或下载请求的后端服务。

## 功能特性

- ✅ 校验 S3 REST 请求的 AWS Signature V4 签名
- ✅ 同时支持 `Authorization` 头与预签名查询参数两种签名方式
- ✅ 支持自定义凭证提供者，可接入数据库或密钥管理系统
- ✅ 可配置的时间偏移容差与预签名 URL 过期时间控制

## 安装

```bash
go get github.com/DullJZ/s3-validate/pkg/s3validate
```

## 快速上手

运行前请设置环境变量 `S3_ACCESS_KEY` 和 `S3_SECRET_KEY`。

```go
package main

import (
    "errors"
    "log"
    "net/http"
    "os"

    "github.com/DullJZ/s3-validate/pkg/s3validate"
)

func main() {
    store, err := s3validate.NewCredentialStore(map[string]string{
        os.Getenv("S3_ACCESS_KEY"): os.Getenv("S3_SECRET_KEY"),
    })
    if err != nil {
        log.Fatal(err)
    }
    verifier := &s3validate.Verifier{Credentials: store}

    http.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
        if _, err := verifier.Verify(r.Context(), r); err != nil {
            if errors.Is(err, s3validate.ErrCredentialsProvider) || errors.Is(err, s3validate.ErrConfiguration) {
                http.Error(w, "Internal error", http.StatusInternalServerError)
                return
            }
            http.Error(w, "Access denied", http.StatusForbidden)
            return
        }
        w.WriteHeader(http.StatusOK)
    })

    log.Fatal(http.ListenAndServe(":8080", nil))
}
```

使用 `errors.Is` 判断 `ErrExpired`、`ErrClockSkew`、`ErrSignatureMismatch` 等类别，使用 `errors.As` 获取 `*s3validate.VerificationError` 的 `Kind` 和 `Source`。凭据提供方应为未知密钥返回或包装 `ErrInvalidAccessKey`，其他查询错误归为 `ErrCredentialsProvider`。原始错误可能包含内部信息，不应直接返回客户端。

### 内存凭证管理

`NewCredentialStore(map[string]string) (*CredentialStore, error)` 每次创建独立实例。多个 `Verifier` 只有显式使用同一个 `*CredentialStore` 才会共享更新。`SecretKey(ctx, ak)` 实现 `CredentialsProvider` 接口，找不到访问密钥时返回 `ErrInvalidAccessKey`。

- `Set(ak, sk string) error` 新增凭证或轮换密钥；`Delete(ak string) bool` 返回是否删除了已有凭证。
- `Replace(map[string]string) error` 原子替换全部凭证。零值 `CredentialStore` 或传给构造函数、`Replace` 的 `nil` 或空 map 都表示拒绝所有请求。
- `Has(string) bool` 判断访问密钥是否存在；`Len() int` 返回凭证数量。

访问密钥和秘密密钥均不能为空或包含 `\r`、`\n`。构造函数、`Set` 和 `Replace` 遇到无效凭证时返回 `ErrInvalidCredential`，不会改变已有快照。构造函数和 `Replace` 会复制输入 map，复制期间调用方不得修改它。

读写可并发进行。每次查询只读取一个完整快照，更新前已开始的查询仍可能使用旧快照完成。

### 自定义行为

- **AllowedClockSkew** —— 设置 `Verifier.AllowedClockSkew`，自定义允许的时间偏移（默认为 5 分钟）。
- **Now** —— 设置 `Verifier.Now` 提供自定义时间源，便于进行可重复的单元测试。

### 兼容旧版 S3 SigV2（默认关闭）

将 `Verifier` 的 `AllowSigV2 bool` 字段设为 `true` 即可校验入站 SigV2 请求。`Authorization` 请求头签名使用 `Date` 或 `x-amz-date`；预签名 URL 的 `Expires` 是以秒为单位的绝对 Unix 时间戳。

路径风格请求的 `SigV2Bucket func(*http.Request) string` 保持为 `nil`。虚拟主机风格请求应由该回调从可信路由信息中获取并返回桶名。SigV4 验签失败后不会回退到 SigV2。SigV2 验签不校验请求体。

## 测试

项目内置了来自 AWS 官方文档的示例用例，用于确保校验逻辑与 SigV4 标准保持一致：

```bash
go test ./...
go test -race ./...
go test -run '^$' -bench CredentialStore -benchmem ./...
```

## 许可证

MIT
