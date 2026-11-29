# 签到的合成风险接口和双入口配置

这些资料来自本地演练。身份、密钥、组织、证件、业务编号和收件内容均为合成。时间是同一演练起点后的整数秒。

使用 Node.js 22.23.4，运行 `npm test` 校验资料、签名和本地来源接口。运行 `npm start` 在 127.0.0.1:4100 提供只读资料接口，端口可由 `PORT` 调整。整个资料服务只需要 Node.js 自带模块。

`GET /healthz` 在资料和公钥加载完成、服务可接收请求时返回 HTTP 200，响应的 `status` 为 `ready`。

`GET /catalog` 返回基础资料。GET /risk?revision=risk-r1&prefix=十六进制前缀 返回指定组的 suffixes。空分组返回空列表。该接口用来代替外部密码风险数据服务。 `GET /events` 返回按到达顺序列出的来源消息，可用 `at` 查询截至指定到达时刻的资料。消息包含 `arrived_at`、来源 `issuer`、类型 `kind`、消息编号 `id`、事实对象 `claims` 及对应的签名封装 `proof`。外部消息编号只在同一来源内使用。时间字段为来源声明，消息到达时刻和其所述业务时刻分别保留。公开测试密钥在 `data/keys.json`。签名封装采用 Ed25519 Compact JWS，头中的 `kid` 指向对应来源公钥，载荷与消息事实及来源关联；它证明该合成消息来源，交付端仍可自行提供真实结果。

risk_sets 分别为清单名称、修订号、生效时刻和备注。risk_matches 仅为生成本地合成查询响应使用。隐私接口的请求参数是 SHA-256 大写十六进制前五位及修订号，响应是该分组中的剩余大写十六进制字符。口令行只提供可重复的假输入。entrypoints 为入口、初见清单修订与相应时刻。reset-visible 和 reset-accepted 是不同入口所能保证的事实。

## 签到决策服务

`npm run service` 在 127.0.0.1:4200 提供本地决策服务（端口可用 `PORT` 调整）。启动时先尝试 `SOURCE_URL`（默认 http://127.0.0.1:4100）读取目录、来源消息与公钥，并只通过隐私查询接口核对口令；来源不可达时退回本地 `data/` 资料和等价的本地隐私查询。从清单更新到真正重设、恢复使用全部在本地办理。来源消息逐条验签，被篡改的一律隔离。

判定只依据：用户本次证明知道的口令、该入口真正核对的清单修订、各站按使用方式公布的生效期（清单生效时刻与签到窗口）。各入口看到的清单修订可能不同；生效中的修订未到达某入口时，该入口视为取不到清单。

接口：

- `POST /login` {entry, account, password, at} → 会话分级。`full` 可正式提交；`change-only` 为更换口令专用；清单不可得返回 503 `list-unavailable`。旧口令与未知口令同样以 `credential-rejected` 拒绝，退出后旧口令不能拓宽访问。
- `POST /reset` {entry, account, currentPassword, newPassword, at} → 在登录入口安全换密。新口令命中清单返回 422 `new-password-listed` 并挂起，失败重试只能接着核对原换密（响应 `continues` 指向同一待办）；受理后按各入口可见性与应适用清单给出 `recovery`。
- `POST /checkin` {event, at, sessionId} 或 {event, at, authenticator:{account, factor}} → 正式提交。只接受已完成所需处理的会话，或登记在本人名下的独立认证器针对该次提交的核验。已确认的签到不因随后换密取消或重复计入。
- `GET /checkin/status?sessionId&at` → 低风险查看自己的签到情况（更换口令专用会话可用，失效会话 403）。
- `GET /member/options?person&at` → 队员确认此刻可用哪种真实身份办理哪一站的签到。
- `GET /security/board?at&station&revision&reason` → 安全班按站、清单修订、问题原因分辨人员：`await-reset`（仍在换密等待）、`path-recheck`（需要路径补核）、`no-normal-entry`（不存在正常提交入口）。
- `GET /duty/blockages?at` 与 `POST /duty/ack` → 值班员处理签到阻滞：`list-unavailable`（取不到风险清单）、`check-incomplete`（新口令检查未完成）。值班员接口只返回账号、场次、原因代码和清单修订名，不返回口令、其摘要或可反查的查询值，也不触发口令查询。
- `GET /reset/status?account&at` → 各入口当前认可的口令记录与可恢复正式提交的状态。

换密跨两个尚在使用的入口：受理入口立即可用，另一入口要等 reset-visible 到达；旧入口不能因暂时找不到新记录就接受旧口令发正式提交用的会话。新清单在换密完成前生效时，服务按应适用的修订重新确认新口令，再决定可从哪个入口恢复正式提交；独立认证器的可用性与换密进度无关，合规认证器不因重试被停用。普通会话变成更换口令专用后，原持有者不能仅凭旧会话提交签到。
