# 持久 Patricia 前缀索引

服务将 0–128 位的二进制前缀和 0–512 字节的不透明载荷保存在一个独占的数据目录中。运行只需要 Python 3.11 标准库，适用于提供 `flock`、目录同步和 `wait4` 的 Linux 与 Darwin。

## 启动和请求

在仓库根目录启动服务。`--port 0` 让系统分配回环端口。恢复成功后 stdout 会输出含 `event: ready`、`port` 和 `pid` 的 JSON。

```sh
work=$(mktemp -d)
python3 -B -m patricia serve --data-dir "$work/index" --port 0
```

在另一终端将 `work` 和 `port` 设为上一步的目录和就绪端口，再提交空前缀和一个三位前缀。

```sh
cat >"$work/request.json" <<'JSON'
{"op":"batch","version":0,"ops":[{"op":"insert","prefix":{"bits":0,"hex":""},"payload":""},{"op":"insert","prefix":{"bits":3,"hex":"a0"},"payload":"aGk="}]}
JSON
python3 -B -m patricia request --port "$port" --input "$work/request.json"
cat >"$work/request.json" <<'JSON'
{"op":"longest","prefix":{"bits":8,"hex":"a8"}}
JSON
python3 -B -m patricia request --port "$port" --input "$work/request.json"
```

线上每连接传输一组请求与响应。每帧由 4 字节网络序无符号长度和 UTF-8 JSON 组成。CLI 读取原始 JSON 文件。成功返回 `ok: true`。退出码 `1` 表示服务明确拒绝，`2` 表示本地输入非法，`3` 表示未获得可确认的回复。前缀用 `bits` 和等长小写 `hex` 表示，按最高位排序，最后一字节的低位补零。`a0/3` 表示 `101`，`a1/3` 非规范。载荷使用规范 Base64，`""` 是空载荷。`longest` 的 `item: null` 表示未匹配。

| `op` | 字段与结果 |
| --- | --- |
| `batch` | 必填预期 `version` 和 1–32 个 `ops`。`insert` 要求精确键缺失，`replace`、`delete` 要求精确键存在。按顺序应用，整批成功后逻辑版本加一。 |
| `quota_set` | 必填预期 `version` 和 `quotas`（0–16 项，每项 `{"prefix":前缀,"limit":0–32768}`）。一次替换整份名额配置；`quotas: []` 取消全部限制。成功后逻辑版本加一，键值不变，返回同版本各项 `used`。 |
| `quota_query` | 无必填字段（可带 `view`）。一次返回当前（或视图固定）版本的完整配置与各范围实际键数 `used`，配置与占用来自同一 `State`。 |
| `longest` / `chain` | 传入 `prefix`，可选 `view`。返回最长已存祖先或由短到长的完整覆盖链，包含完整前缀、原载荷与版本。 |
| `open_view` / `close_view` | 打开时返回 `view` 和固定版本，关闭时传回 `view`。过期、关闭或重启后令牌失效。 |
| `scan` | 传入 `view`、`prefix`、可选 `limit` 和上一页 `cursor`。按位词典序，祖先先于后代，`0` 先于 `1`。游标绑定视图和扫描前缀，`cursor: null` 表示终页。 |
| `compact` / `status` | `compact` 启动单个后台整理并返回作业 ID。`status` 提供逻辑版本、物理序号、作业状态、段表、逻辑字节、实际磁盘块字节和预留。 |

读响应中的 `access` 计数包括实际遍历的节点页、解码的载荷页和页缓存未命中次数。最长匹配只解码最终命中的载荷。分页依据末键跳过已消费的子树，只前瞻一项。

## 落盘与恢复

`*.pages` 是不可变世代文件。页头含格式与类型标识 `PTN1` 或 `PTV1`、正文长度和 CRC32。页引用包含 16 字节世代标识及 8 字节段内偏移。节点记录压缩边、两个可空分支和可空的载荷引用。根是空边哨兵，批次仅复制修改路径。插入可能切分压缩边，删除可能合并无载荷的单孩子节点。段内页最大 4 KiB。

候选段写完先同步文件和目录，再追加 `PTW1` 提交帧。WAL 同步是耐久提交点，记录父根、候选根、物理序号和逻辑版本。接着，服务同步 `root.next` 并原子替换 `root`，同步目录后截断并同步已覆盖 WAL，最后发布内存根并回复。重启验证完整帧、序号、根关系、可达节点与载荷，再清理不完整的尾帧和不可达候选。完整坏帧、提交引用丢失或页校验错误会使启动失败，原文件保留。将损坏目录归档，从可信备份恢复到另一个目录。第二个进程会在目录锁处退出。

整理绑定物理根并复制其活页。在复制时，写入仍可提交。整理发布前再次比较物理根，有冲突便丢弃候选并最多再试一次。成功整理只改变物理序号。活跃视图和已接纳的读请求分别保护旧根。旧段在清单和 WAL 已排除、视图已关闭或过期、读请求与整理者均已退出时才可回收。平常写入保守保留共享世代，整理后可释放整段。

## 前缀名额（quota）

多个业务组共用一个索引时，名额按**键数**（不是载荷字节数）限制每个规范二进制前缀下的活键：精确等于该前缀的键及其所有后代都计入；空载荷的键也占一个名额；配置前缀的严格祖先键不计入。`""`（0 位空前缀）覆盖全库；多个前缀嵌套时各自独立计数、同时有效，一个键可同时计入多个范围。每个目录最多 16 个不同前缀，每个名额 `0–32768`；名额为 0 表示该范围一个键都不能有。

名额配置是一份随逻辑版本持久化的整份配置。`quota_set` 携带必填的预期逻辑版本，**一次替换**全部名额；`"quotas": []` 取消全部限制。成功后逻辑版本加一，树根与键值不变，响应直接带回各范围在该版本的 `used`。`quota_query` 返回同一版本的配置与实际占用（可带 `view` 固定到旧快照）。用旧版本目录直接启动时，根记录没有名额字段，按“没有任何名额”处理。

```sh
work=$(mktemp -d); port=<ready 输出的 port>
cat >"$work/q.json" <<'JSON'
{"op":"quota_set","version":64,"quotas":[
  {"prefix":{"bits":3,"hex":"a0"},"limit":2048},
  {"prefix":{"bits":6,"hex":"b0"},"limit":1024}]}
JSON
python3 -B -m patricia request --port "$port" --input "$work/q.json"
# {"ok":true,"version":65,"quotas":[{"prefix":{"bits":3,"hex":"a0"},"limit":2048,"used":2048}, ...]}
cat >"$work/qq.json" <<'JSON'
{"op":"quota_query"}
JSON
python3 -B -m patricia request --port "$port" --input "$work/qq.json"
```

`quota_set` 的拒绝结果可区分：

| `error` | 含义 |
| --- | --- |
| `bad_quota` | `quotas` 不是列表、超过 16 项、条目字段不符、`limit` 不是 `0–32768` 整数（含布尔）、前缀非法或非规范 |
| `quota_duplicate` | 同一次替换中出现两个相同的规范前缀 |
| `conflict` | 预期逻辑版本与当前版本不一致（与普通 `batch` 共用同一版本竞争） |
| `quota_below_occupancy` | 新名额低于该范围当前占用；`detail.ranges` 给出 `prefix/limit/used` |

普通 `batch` 仍先按原顺序逐条检查 `insert/replace/delete` 的存在性等合法性；全部操作在内存中的改后键集合上完成后，才按**整批完成后**的各范围占用裁决。因此满额时可以在同一批里先插入新键、再删除旧键，只要批末所有范围都不超过上限。任一范围超额则整批拒绝（`quota_exceeded`，`detail.ranges` 给出批末投影的 `limit/used`），批内所有修改（包括名额范围之外的键）一并丢弃，逻辑版本不变。`quota_set` 与 `batch` 以同一预期版本竞争写锁与版本号，最多一笔成功；失败方重新 `quota_query`/`status` 读取版本与占用后，按届时的键集合和名额重新提交即可。

名额配置保存在 `root` 清单和 `PTW1` 提交帧的 `State.quotas` 中；纯名额提交只推进物理序号与逻辑版本、复用同一树根，恢复时按父/提交状态的迁移关系校验（数据批次必须换根且携带原名额，整理只换物理根并携带名额，名额替换必须根不变且名额变化）。SIGKILL 落在 `quota_prepare`（WAL 之前）等价于未生效，落在 `quota_wal`/`quota_rotation`（WAL 已同步或清单已替换）则按新配置恢复。

固定验收回归：

```sh
python3 -B -m unittest discover -s tests -v          # 含 tests/test_quota.py 的语义/竞争/恢复用例
python3 -B tools/verify_quota.py --report-dir "$(mktemp -d)"
```

`tools/verify_quota.py` 用确定性的 2,048 键夹具（位串 `10110` 加编号 0–2047 的 11 位二进制，按编号升序每批 32 个、空载荷）执行题目时序：配置 `101`=2048、`101100`=1024 → 插入精确键 `101100` 加范围外 `0` 的整批超额拒绝 → 在 `compact_candidate` 闸门（整理已取得工作版本、尚未发布）暂停期间，经请求 CLI 完成“插入 `101100`（载荷 `61`）+ 删除编号 0 的键”换键并由另一客户端点查回退读到新载荷，两请求在期限内回复后才放行整理。改动侧预热一次、正式三轮，逐轮统计放行前确认的换键批数与正确点查数（均须为 1）；同时从 git 基线 `f3d09b8` 冻结一份源码，以相同键集合、时序、Python、文件系统与传输模式（环境 cgroup 固定 2 CPU / 2048 MiB / 128 PID，并绑定前两个 CPU）各跑预热一次加三轮作进度对照。工具还用独立目录对真实服务进程发 `SIGKILL`，覆盖名额替换与满额换键的“尚未耐久”和“已耐久未回复”四个窗口（名额侧先删一个内层键再把内层上限 1024→1023 以区分生效侧），每次原目录重启后核对版本、键值、名额、占用与下一笔插入裁决，再提交合法批次、读回并再次重启；最后验证已提交数据损坏时拒绝就绪且文件现场哈希不变。最后一行输出 `quota-verification-v1` JSON 报告，任一断言失败退出码非零。

## 上限、排错和验证

请求和响应帧上限为 64 KiB 和 192 KiB。服务最多接纳 16 条连接、4 个请求执行线程、16 项排队请求、1 个后台整理、1024 个缓存页、1024 个页段、32768 个活键及 16 个最长 60 秒的视图。扫描单页最多 64 项。磁盘预算默认 256 MiB，`--budget` 可收紧。提交前计入候选页、元数据和整理所需预留。段回收完成后才释放对应预算。

- 复用已经成功提交的 `version: 0` 可观察 `conflict`。读取版本和数据并判断下一步。CLI 遇到断开或等待超时会返回 `result_unknown`，请先复查版本与键，再决定是否提交新批次。
- 使用 `{"bits":1,"hex":"81"}` 可观察 `bad_prefix`。使用较小的 `--budget` 提交大批次可观察 `capacity`。`view_capacity`、`queue_full` 和整理的 `compaction_conflict` 也表示本次未完成相应动作。
- 请求接收、排队加可取消处理、回包分别使用 3、10、3 秒绝对期限。磁盘同步可能阻塞。进入不可撤销提交区后，超时或 I/O 故障可能留下已提交但未报告的结果。提交 I/O 故障会停止服务，正式重启判定结果。
- 用 `SIGTERM` 停止服务。关闭会停止接纳、取消未开始的工作，并唤醒连接。独立监护进程在关闭期限 10 秒后强杀仍未退出的服务。重启时使用原目录。

```sh
python3 -B -m unittest discover -s tests -v
python3 -B tools/verify_baseline.py --report-dir "$(mktemp -d)"
python3 -B tools/verify_quota.py --report-dir "$(mktemp -d)"
```

验证从临时目录启动真实服务，使用独立线性 oracle 检查查询和版本，在明确的耐久边界暂停进程并发送真实 `SIGKILL`，随后用正式入口重启。基线每轮加载 2048 键，以固定种子生成四个客户端各 240 项操作，计时包含整理。一次预热后测三次，逐轮记录请求、提交、冲突和服务进程的 `wait4` RSS 高水位。测试 stdout/stderr、客户端和服务日志都在最后一行 `systems-baseline-v1` JSON 中。若沙箱禁止回环 TCP，验证用继承管道承载相同的帧和服务处理代码，并显式记录传输模式。目标 Mac 的性能需要在目标环境实测。所有运行目录、捕获文件和报告都可放在临时目录。
