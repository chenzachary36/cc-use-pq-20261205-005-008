# 田间网关遥测接收台

田间网关把缓存的压力和流量读数签名后交给接收台。接收台按站点、网关及密钥轮次核验身份，记录重复、冲突和序列积压，并用可信且时效合格的读数给出站点监控状态。值班员可确认告警、查看当时的阈值和签名原文，并把回执及审计段带到离线机器核验。授权现场人员另以独立 Ed25519 身份签名登记作业时段与实际开始、结束证据；服务按作用范围和可确定的时间套用相应作业方式阈值。整个服务接收遥测、签名作业证据及管理操作。

## 运行

运行时使用 Node.js 22.23.4 和 npm 10.9.9，无第三方包。SQLite 文件由服务创建，目标目录需要事先存在。由操作环境设置 `FIELDLINK_OPERATOR_TOKEN`，值为 32 到 128 个 base64url 字符。服务固定监听回环地址。来自现场的传输应由部署方的加密通道转交；本接口的签名提供来源和内容校验，内容本身以明文 JSON 表示。
 
```sh
npm start -- serve --database fieldlink.sqlite --port 8090
npm test
npm run build
npm run acceptance
npm run acceptance:work
```

验收程序在临时目录产生合成读数、密钥和数据库，走本机 HTTP 接口，实际执行重开、补传、确认和轮换，并核验导出的证据。关闭服务时使用 SIGINT 或 SIGTERM，服务等待已建立的请求结束后关闭数据库。备份在线数据库应采用 SQLite 一致性备份方式。

另有 `npm run acceptance:work` 运行作业时段关联验收：在临时目录建立站点、两台网关和一名现场人员，用真实 HTTP 与 Ed25519 签名走完“冲洗迟到的开/闭确认与持续遥测相遇”和“关阀检查先到结束证据”两条线，核验当前待办、历史结论的补充解释、回执/作业签名与审计链。

## 请求协议

所有 JSON 写请求使用 UTF-8 与 `Content-Type: application/json`，请求体上限 24 KiB。操作接口需要 `Authorization: Bearer <操作凭据>`。遥测上传只核验逐帧签名。错误响应包含 `error.code` 和 `error.message`。请求格式错误不写入任何帧；格式正确的批次返回逐帧业务结果，意外处理故障回滚整批。

| 方法与路径 | 请求或返回 |
| --- | --- |
| `POST /v1/sites/:site` | 创建站点，提交 `pressureMinKpa`、`flowMaxLpm` 和 `freshnessMs`。 |
| `PUT /v1/sites/:site/policy` | 提交 `expectedRevision` 及包含相同阈值字段的 `policy`。版本冲突返回 409。 |
| `POST /v1/gateways` | 提交 `site`、`gateway` 和 `publicKey`。每个网关编号全局唯一，密钥不得与历史注册重复。 |
| `POST /v1/gateways/:gateway/rotate` | 提交 `expectedEpoch` 和下一把 `publicKey`。新轮次从序号 1 起重新接收。 |
| `POST /v1/gateways/:gateway/revoke` | 提交 `expectedEpoch`。撤销可原样重试。使用新密钥轮换后可恢复。 |
| `POST /v1/telemetry` | 提交含 1 至 32 条 `{packet, signature}` 的 `frames` 数组。 |
| `GET /v1/gateways/:gateway/progress` | 查看当前轮次连续前缀、可接收上界、已见最高序号、实际缺口与等候时间。未见过的位置不计入缺口。 |
| `GET /v1/gateways/:gateway/epochs/:epoch` | 查询某轮次的公开校验材料及其当前信任状态。 |
| `GET /v1/receipts/:gateway/:epoch/:sequence` | 查询签收时间、最终处理状态、原始签名与归一后的数据包。 |
| `GET /v1/sites/:site/status` | 查看站点状态、覆盖完整性、每台设备的最后读数和当前告警。 |
| `GET /v1/sites/:site/incidents?after=0&limit=50` | 按告警编号分页查询历史。继续查询时用上一页的 `next`。 |
| `GET /v1/sites/:site/incidents/:incident` | 查看告警的原始读数、决策阈值版本、开启、确认及关闭事件的审计锚点。 |
| `POST /v1/sites/:site/incidents/:incident/acknowledge` | 提交 `disposition`，取值 `checking` 或 `field-visit`。第一次确认不可改写，同内容可重试。 |
| `POST /v1/sites/:site/field-people` | 登记有权现场人员，提交 `person`、`publicKey`（标准 base64 Ed25519 SPKI DER）与可选 `displayName`。人员在站点内唯一，公钥全局不得重复。别名 `field-workers`；也可用 `POST /v1/field-people`（或 `/v1/field-workers`）并在请求体带 `site`。 |
| `GET /v1/sites/:site/field-people` / `GET /v1/sites/:site/field-people/:person` | 列出或查询现场人员及其公钥指纹。 |
| `PUT /v1/sites/:site/work-modes` | 发布作业方式阈值表，提交 `expectedRevision`（首次为 `0`，也接受 prospective `1`）与 `modes`：以方式代码（如 `irrigation`、`flushing`、`valve-check`）为键，每个含 `pressureMinKpa`、`flowMaxLpm`。版本冲突返回 409。 |
| `GET /v1/sites/:site/work-modes` | 查看当前方式阈值表与 `revision`（未发布时为 `{revision:0,modes:{}}`）。 |
| `POST /v1/sites/:site/work-windows` | 值班员代登记作业时段，提交 `code`、`mode`、`gateways`（作用范围，1 至 32 个本站网关）、可空 `plannedStartAt`、`plannedEndAt`。代码在站点内唯一；`mode` 必须已有发布的阈值。别名路径 `work-periods`。 |
| `GET /v1/sites/:site/work-windows` / `GET /v1/sites/:site/work-windows/:code` | 列出时段或查看单一时段：端点证据、确定性、方式政策游标、签名报告，以及当前待办和历史告警的补充解释。 |
| `POST /v1/work-evidence` | 现场人员签名提交作业报告，请求体为 `{evidence, signature}` 单条或 `{reports:[{evidence, signature}]}`（1 至 32 条）。只核验现场人员签名，不需要操作凭据。别名 `/v1/work-reports`、`/v1/work-events`。 |
| `GET /v1/audit?after=0&limit=50` | 取得全局审计段。后续请求使用 `next.position` 和 `through=target.position` 固定终点。 |

网关公钥是标准 base64 编码的 Ed25519 SPKI DER。包包含 `version`、`site`、`gateway`、`epoch`、`sequence`、`observedAt`、`pressureKpa`、`flowLpm` 这八个字段。版本固定为 1。编号由小写字母开头，后接小写字母、数字或连字符，长度至多 48。轮次和序号为正整数，最大 2147483647。时间为整数 UTC 毫秒，压力和流量分别限制在 0 至 2500 kPa 和 0 至 20000 L/min，均以整数表示。

签名数据是下列 JSON 数组的紧凑 UTF-8 编码，使用标准 Ed25519，签名转为标准带填充的 base64。对象属性顺序不影响签名。可以使用 `node src/cli.js sign --input outbox.json --private-key local-private.pem` 为 `{"packets":[...]}` 格式的本地待发包生成上传请求体。

```text
["fieldlink.telemetry.v1",version,site,gateway,epoch,sequence,observedAt,pressureKpa,flowLpm]
```

现场作业报告使用独立签名域 `fieldlink.work.v1`，同样是固定数组的紧凑 UTF-8 编码与标准 Ed25519。登记报告（`type` 为 `register`）的签名数组为：

```text
["fieldlink.work.v1",1,site,person,code,"register",mode,scopeSorted,plannedStartAt,plannedEndAt,eventAt]
```

其中 `scopeSorted` 是按字典序排序、去重的网关编号数组；`plannedStartAt`、`plannedEndAt` 没有计划时间时用 `null`。开始/结束证据（`type` 为 `start` 或 `end`）的签名数组为：

```text
["fieldlink.work.v1",1,site,person,code,type,eventAt]
```

`eventAt` 是现场人员断言的实际开始/结束毫秒时间；服务接收时间另行记录。可以用 `node src/cli.js sign-work --input work-outbox.json --private-key field-private.pem` 为 `{"reports":[<上述 evidence 对象>, ...]}` 生成 `{"reports":[{"evidence":...,"signature":...}]}`，直接作为 `/v1/work-evidence` 的请求体。作业包不含任何方式字段：网关永远不能声明作业方式，遥测包仍只有原来的八个字段。

## 签收与监控

接收窗口上界是连续处置前缀加 64。每个位置只接受第一个已认证且符合窗口与接收时间要求的内容。离服务器时间超过 30 秒的未来观测退回。乱序帧先处于 `held`，缺口补齐后按序处置。逐帧结果可能为 `accepted`、`duplicate`、`denied`、`epoch-retired`、`sequence-conflict`、`future-observation` 或 `outside-window`。同一批返回事务完成后的回执状态。相同内容的重传保持初次签收时间。冲突不覆盖原帧。轮换丢弃旧轮次尚未处置的帧并保留原回执，旧轮次只接受精确重试。当前撤销期间停止接收整个网关的通信，已撤销密钥永久失去接收资格。

处置时仍在有效期内且观测时间高于当前读数的帧才会更新监控，其余标记 `ignored` 并照常越过该序号。迟到的低压值不会代替更新的正常读数。低于下限的压力和高于上限的流量分别开启告警，确认只记录值班进度。时效以服务器决策时间为准，读数过期不会自动写入一条正常读数或关闭告警。站点只在启用的网关都提供有效读数时显示覆盖完整，有有效告警则报告告警，其余不完整情形显示未知。禁用网关单独列出。

修改阈值会关闭旧版本告警，随后使用新版本重新判断仍然有效的当前读数。撤销与轮换停止用旧轮次读数判断当前情况，相应告警保留在历史里。网关密钥、签收状态、告警和审计在同一事务中持久化。站点状态和告警档案使用一致的读取视图。

## 作业时段、方式阈值与迟到证据

灌溉、冲洗和关阀检查对压力、流量有不同的合理区间。值班员先通过 `PUT /v1/sites/:site/work-modes` 发布按方式代码区分的阈值表（独立于站点基础策略 `policy`，同样版本化并写入审计）；现场人员由值班员经 `POST /v1/sites/:site/field-people` 登记 Ed25519 公钥后，用签名报告维护作业时段。两类身份分别核验：遥测逐帧验网关密钥，作业报告逐份验现场人员密钥；现场人员不是操作凭据持有人，不能改阈值或确认告警。

一个时段（`code` 在站点内唯一）包含方式 `mode`、作用范围 `scope`（明确列出的本站网关）和可选的计划时间。计划时间只是安排声明，**永远不会被当作实际开始或结束事实**；判断只使用经签名核实的 `start`/`end` 证据上的 `eventAt`。

阈值作用于一条读数必须同时满足范围与时间确定：

- 时段两端证据齐全（状态 `complete`）且读数 `observedAt` 落在 `[startAt, endAt]`（边界包含）：使用该方式阈值，判断确定性为 `certain`，告警记录 `workWindow`、`workMode`、`modePolicyRevision` 与 `workCertainty:"certain"`。
- 只有已核实的开始（状态 `started`）：对 `observedAt >= startAt` 的读数按方式阈值判断，确定性标记为 `provisional`，响应与告警上保留 `missingEvidence:["end"]`；结束确认可能迟到。
- 只有结束（状态 `ended`）或尚无端点（`declared`）：时间区间无法确定，不套用方式阈值，读数仍按站点基础策略判断，界面说明缺少哪一端证据。
- 作用范围之外的网关（例如同站的无关支管设备）始终使用基础策略，接收、签收与监控都不受时段影响，也不会被停报。
- 多个时段同时覆盖同一读数且方式不同时，按确定性、开始时间和代码确定性选取，并在 `workContext.ambiguous` 与 `alternatives` 中披露。

迟到证据到达时在同一事务内完成：核验签名、幂等/冲突处理、写入报告与审计、更新时段，然后对**作用范围内仍有有效当前读数的网关**执行与改阈值相同的对账——关闭其未决告警（原因 `work-start-confirmed` 或 `work-end-confirmed`），用当前可确定的策略重新判断最新读数，必要时开启带时段锚点的新告警。旧帧与旧告警不被改写：以前已确认的告警、其处置和开启时所依据的签名读数照样可查。

时段详情（`GET /v1/sites/:site/work-windows/:code`）的 `reconciliation.explanations` 把作用范围内、开启读数落在已证区间内的历史告警逐条与该时段锁定的方式阈值比较：`mode-explained` 表示该读数在作业方式下不再越限（旧结论作为补充解释保留），`mode-still-hazardous` 表示即使按作业预期仍越限（有意义的告警没有被放宽阈值盖掉）。告警档案 `GET /v1/sites/:site/incidents/:incident` 的 `work` 字段对新告警给出 `decision-context`（所用时段、方式政策修订与审计游标、基础政策修订、开启回执），对旧告警给出 `later-explanation`（迟到证据匹配的时段与比较结论）。值班员对当前仍需处理的工作上下文告警照常调用 acknowledge，并可沿档案追到所用时段、方式政策和原基础政策。

作业报告与遥测一样有幂等语义：完全相同的签名报告重放返回 `duplicate` 且不新增审计；同一时段同一类型出现不同内容时返回 `evidence-conflict` 并保留首份摘要。报告原文、签名与摘要保存在 `work_reports`，每个端点事件进入全局审计链（`work-window-declared`、`work-start-confirmed`、`work-end-confirmed`、`work-evidence-conflict`、`field-person-enrolled`、`work-modes-published`/`work-modes-changed`）。

## 离线核验

`verify-receipt --receipt <文件> --key-record <文件> --fingerprint <摘要>` 复核包的签名、来源与内容摘要。指纹应从已信任的注册记录获得。接收时间、处置状态和告警依据属于服务记录，可通过审计证据另行核验。

`verify-audit --page <文件> --anchor <文件> [--target <文件>]` 校验审计段。锚点格式为 `{"position":0,"digest":"<64 个零>"}` 或已保留的后续游标。跨页验证时继续使用上一页的 `next` 与原来的 `target`。审计链能与外部保留的可信检查点比较，观察记录是否改写、截断或遗漏。首次导出取得的终点需要独立保存，才能约束未来验证。

`verify-work --report <文件> --person-record <文件> --fingerprint <摘要>` 复核现场作业报告的签名、人员作用域与内容摘要。报告文件是 `{evidence, signature}` 形式；人员记录为 `{"site","person","publicKey","fingerprint"}`，指纹应来自值班员登记现场人员时返回的已信任记录。作业时段、端点时间与对账结论属于服务记录，可通过审计证据另行核验。
