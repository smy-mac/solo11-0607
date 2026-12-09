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
| `longest` / `chain` | 传入 `prefix`，可选 `view`。返回最长已存祖先或由短到长的完整覆盖链，包含完整前缀、原载荷与版本。 |
| `open_view` / `close_view` | 打开时返回 `view` 和固定版本，关闭时传回 `view`。过期、关闭或重启后令牌失效。 |
| `scan` | 传入 `view`、`prefix`、可选 `limit` 和上一页 `cursor`。按位词典序，祖先先于后代，`0` 先于 `1`。游标绑定视图和扫描前缀，`cursor: null` 表示终页。 |
| `compact` / `status` | `compact` 启动单个后台整理并返回作业 ID。`status` 提供逻辑版本、物理序号、作业状态、段表、逻辑字节、实际磁盘块字节、预留和核查状态。 |
| `verify` / `verify_status` | `verify` 启动一项后台落盘核查，固定核查发起时已提交状态的逻辑版本和物理序号；核查进行中再次发起返回 `verify_busy`。`verify_status` 在任意连接上查询进度与结论，可经由 `status` 的 `verify` 字段一并取得。 |

读响应中的 `access` 计数包括实际遍历的节点页、解码的载荷页和页缓存未命中次数。最长匹配只解码最终命中的载荷。分页依据末键跳过已消费的子树，只前瞻一项。

## 落盘与恢复

`*.pages` 是不可变世代文件。页头含格式与类型标识 `PTN1` 或 `PTV1`、正文长度和 CRC32。页引用包含 16 字节世代标识及 8 字节段内偏移。节点记录压缩边、两个可空分支和可空的载荷引用。根是空边哨兵，批次仅复制修改路径。插入可能切分压缩边，删除可能合并无载荷的单孩子节点。段内页最大 4 KiB。

候选段写完先同步文件和目录，再追加 `PTW1` 提交帧。WAL 同步是耐久提交点，记录父根、候选根、物理序号和逻辑版本。接着，服务同步 `root.next` 并原子替换 `root`，同步目录后截断并同步已覆盖 WAL，最后发布内存根并回复。重启验证完整帧、序号、根关系、可达节点与载荷，再清理不完整的尾帧和不可达候选。完整坏帧、提交引用丢失或页校验错误会使启动失败，原文件保留。将损坏目录归档，从可信备份恢复到另一个目录。第二个进程会在目录锁处退出。

整理绑定物理根并复制其活页。在复制时，写入仍可提交。整理发布前再次比较物理根，有冲突便丢弃候选并最多再试一次。成功整理只改变物理序号。活跃视图和已接纳的读请求分别保护旧根。旧段在清单和 WAL 已排除、视图已关闭或过期、读请求与整理者均已退出时才可回收。平常写入保守保留共享世代，整理后可释放整段。

## 在线落盘核查

普通查询经过页缓存，命中缓存不能证明磁盘内容完好。`verify` 在后台对**发起时已提交的状态**做整树核查：绕过页缓存直接打开段文件，按可达性遍历每个节点页与载荷页，校验页头、CRC32、压缩边、分支关系、载荷上限和键数。核查全程只读，不改变任何键值、逻辑版本或物理序号。

核查像读请求一样固定并钉住一个 `(version, sequence)` 快照，因此与写入、整理并发时只核查该历史物理状态；期间新提交的状态不受影响，调用方会得到准确标记为历史的结论，也可以在其后对更新的状态再发起核查。结论有三类，外加运行状态：

| 字段 | 含义 |
| --- | --- |
| `status: running` | 核查进行中，`nodes_checked`、`payloads_checked`、`pages_checked`、`generations_checked` 实时增长。 |
| `status: passed` | 覆盖状态的全部可达节点与载荷均完整通过；健康的空索引（零节点、零载荷）同样得到完整通过结论。 |
| `status: corrupt` | 在磁盘上发现校验或结构损坏，`detail` 给出首个故障，`found_corrupt: true`。 |
| `status: incomplete` | 因关闭、存储 I/O 故障等未取得完整结论，`incomplete: true`；这不是通过，也不是损坏判定。 |

每条结论都带实际覆盖的 `version`（逻辑版本）和 `sequence`（物理序号）。`current_checked` 仅在结论完整（`passed` 或 `corrupt`）**且**覆盖版本与序号都等于当前状态时为真：即使逻辑版本相同，旧物理序号的结论也不能充当新物理状态（例如整理后）的结论。`current_version`、`current_sequence` 给出当前状态以便比对。同一时刻只允许一项核查，重复发起得到明确的 `verify_busy`。

若 `corrupt` 命中的正是当前状态，服务将索引置为隔离（`quarantined: true`）：后续 `batch` 与 `compact` 返回 `index_corrupt`，读请求仍可服务，现场文件原样保留，用原目录正式启动会在恢复校验处拒绝就绪。若损坏只属于被旧视图或旧核查钉住的历史副本，则只记录该历史结论，当前健康索引继续接受写入和整理，也不会被标记为已通过；旧视图释放、核查结束后，无引用的旧空间照常回收。核查状态仅存在于内存，强杀后重启不会把中断的核查报告为通过，需要重新核查。

```sh
printf '%s' '{"op":"verify"}' >"$work/verify.json"
python3 -B -m patricia request --port "$port" --input "$work/verify.json"
printf '%s' '{"op":"verify_status"}' >"$work/status.json"
python3 -B -m patricia request --port "$port" --input "$work/status.json"
```

## 上限、排错和验证

请求和响应帧上限为 64 KiB 和 192 KiB。服务最多接纳 16 条连接、4 个请求执行线程、16 项排队请求、1 个后台整理、1024 个缓存页、1024 个页段、32768 个活键及 16 个最长 60 秒的视图。扫描单页最多 64 项。磁盘预算默认 256 MiB，`--budget` 可收紧。提交前计入候选页、元数据和整理所需预留。段回收完成后才释放对应预算。

- 复用已经成功提交的 `version: 0` 可观察 `conflict`。读取版本和数据并判断下一步。CLI 遇到断开或等待超时会返回 `result_unknown`，请先复查版本与键，再决定是否提交新批次。
- 使用 `{"bits":1,"hex":"81"}` 可观察 `bad_prefix`。使用较小的 `--budget` 提交大批次可观察 `capacity`。`view_capacity`、`queue_full` 和整理的 `compaction_conflict` 也表示本次未完成相应动作。
- 核查进行中再次 `verify` 返回 `verify_busy`。当前状态被核查判定损坏后，写入和整理返回 `index_corrupt`；请归档损坏目录并从可信备份恢复到另一个目录。`incomplete` 只表示未取得完整结论，可重新发起核查。
- 请求接收、排队加可取消处理、回包分别使用 3、10、3 秒绝对期限。磁盘同步可能阻塞。进入不可撤销提交区后，超时或 I/O 故障可能留下已提交但未报告的结果。提交 I/O 故障会停止服务，正式重启判定结果。
- 用 `SIGTERM` 停止服务。关闭会停止接纳、取消未开始的工作，并唤醒连接。独立监护进程在关闭期限 10 秒后强杀仍未退出的服务。重启时使用原目录。

```sh
python3 -B -m unittest discover -s tests -v
python3 -B tools/verify_baseline.py --report-dir "$(mktemp -d)"
python3 -B tools/verify_online.py --report-dir "$(mktemp -d)"
```

`verify_online.py` 用与服务相同的 Python、本地文件系统和传输模式，在 2 CPU、2048 MiB、128 PID 的资源信封内（有 cgroup v2 委托时写入 `cpu.max`、`memory.max`、`pids.max`，否则用 `prlimit` 并在报告中注明），从空目录以固定请求顺序、无随机输入各跑一次预热和三次正式轮次。冻结起点分别取后台核查与后台整理的受控窗口，逐轮记录后台工作完成前成功的耐久批次数和正确点查数，并核对核查覆盖的逻辑版本、物理序号与历史/当前结论。

验证从临时目录启动真实服务，使用独立线性 oracle 检查查询和版本，在明确的耐久边界暂停进程并发送真实 `SIGKILL`，随后用正式入口重启。基线每轮加载 2048 键，以固定种子生成四个客户端各 240 项操作，计时包含整理。一次预热后测三次，逐轮记录请求、提交、冲突和服务进程的 `wait4` RSS 高水位。测试 stdout/stderr、客户端和服务日志都在最后一行 `systems-baseline-v1` JSON 中。若沙箱禁止回环 TCP，验证用继承管道承载相同的帧和服务处理代码，并显式记录传输模式。目标 Mac 的性能需要在目标环境实测。所有运行目录、捕获文件和报告都可放在临时目录。
