# request-guard-spring

一个轻量级的恶意请求检测 Spring Boot Starter：在请求到达 Controller 之前，通过 Servlet Filter 对 URI、查询串、参数、请求头和请求体做基于规则的特征分析，识别 SQL 注入、XSS（含 JSONP 回调注入）、路径穿越、命令注入、JNDI 注入（Log4Shell）、SSRF（内网目标/云元数据/gopher 等协议探测）、fastjson autotype 反序列化、扫描器指纹、管理端口探测等常见攻击，按配置选择拦截或仅告警。同时提供 Spring Boot 2 / 3 / 4 三个版本的 starter，规则库、配置项与事件 API 完全一致。

- **零配置接入**：引入依赖即生效，默认 `block` 模式，拦截 HIGH 级别命中并返回 403
- **防绕过**：递归 URL 解码，`%27`、`%2527` 双重编码同样命中
- **分级规则**：33 条内置规则按 HIGH / MEDIUM / LOW 分级，误报率高的形状（如 `select ... from`）仅监控不拦截
- **有界内存**：请求体最多缓存 1MB 参与检测，超大请求自动跳过 body 检测，下游照常读到完整请求体
- **可扩展**：yaml 自定义规则、Spring 事件订阅、`DetectionEngine` 可注入自定义规则列表
- **失败开放**：检测引擎自身异常时放行请求，防护组件故障不影响业务

## 快速开始

### 1. 添加依赖

按宿主应用选择对应版本（配置项与行为完全一致）：

| 依赖 artifactId | 基线版本 | 适用应用 | 最低 JDK |
|---|---|---|---|
| `request-guard-spring-boot2-starter` | Spring Boot 2.7.18 | Boot 2.x（javax.servlet） | 8 |
| `request-guard-spring-boot3-starter` | Spring Boot 3.5.9 | Boot 3.x（jakarta.servlet） | 17 |
| `request-guard-spring-boot4-starter` | Spring Boot 4.0.7 | Boot 4.x（jakarta.servlet） | 17 |

```xml
<!-- 以 Spring Boot 3.x 为例 -->
<dependency>
    <groupId>io.github.zhangyunan1994</groupId>
    <artifactId>request-guard-spring-boot3-starter</artifactId>
    <version>0.1.0-SNAPSHOT</version>
</dependency>
```

版本发布到 Maven Central 之前，需要先安装到本地仓库：

```bash
git clone https://github.com/zhangyunan1994/request-guard-spring.git
cd request-guard-spring
mvn clean install
```

### 2. （可选）配置

不配置任何属性时，starter 使用默认值直接生效。

```yaml
request-guard:
  enabled: true                  # 总开关，false 时不注册 Filter
  mode: block                    # block=拦截 / monitor=只告警不拦截
  severity-threshold: HIGH      # block 模式下达到该级别才拦截
  default-rules-enabled: true   # 是否加载内置规则库
  inspect-headers:              # 参与检测的请求头
    - User-Agent
    - Referer
    - Cookie
  whitelist-paths:               # Ant 风格白名单，完全跳过检测
    - /actuator/**
  max-body-size: 1MB            # body 参与检测的上限，超出只跳过 body 检测
  custom-rules:                  # 追加自定义规则
    - id: internal-codename
      attack-type: PROBE         # SQL_INJECTION/XSS/PATH_TRAVERSAL/COMMAND_INJECTION/JNDI_INJECTION/DESERIALIZATION/SSRF/SCANNER/PROBE
      severity: HIGH
      pattern: "(?i)\\bproject-xf-7788\\b"
      description: 内部代号不得出现在流量中
```

### 3. 订阅检测事件（可选）

每次产生命中都会发布 `RequestGuardDetectionEvent`，用普通 `@EventListener` 接入告警链路：

```java
@Component
public class GuardAuditListener {

    @EventListener
    public void onDetection(RequestGuardDetectionEvent event) {
        String rules = event.getMatches().stream()
                .map(match -> match.rule().id())
                .distinct()
                .collect(Collectors.joining(","));
        log.warn("[audit] {} {} ip={} rules=[{}] blocked={}",
                event.getMethod(), event.getUri(), event.getClientIp(), rules, event.isBlocked());
        // 转发到钉钉/邮件/SIEM ...
    }
}
```

## 配置项

所有配置前缀为 `request-guard`。

| 属性 | 默认值 | 说明 |
|---|---|---|
| `enabled` | `true` | 总开关，`false` 时不注册 Filter，业务零开销 |
| `mode` | `block` | `block`：命中阈值规则 → 403；`monitor`：仅日志 + 事件，不拦截 |
| `severity-threshold` | `HIGH` | block 模式下的拦截阈值，取值 `LOW` / `MEDIUM` / `HIGH` |
| `order` | `HIGHEST_PRECEDENCE + 20` | Filter 注册顺序，需要早于业务 Filter 时调小 |
| `max-body-size` | `1MB` | 请求体检测缓冲上限，超出时跳过 body 检测（防内存放大攻击） |
| `inspect-headers` | `User-Agent, Referer, Cookie` | 参与检测的请求头名称列表 |
| `whitelist-paths` | 空 | Ant 风格路径白名单，命中则完全跳过检测 |
| `default-rules-enabled` | `true` | 是否加载内置 26 条规则库 |
| `custom-rules` | 空 | 追加自定义规则，每条需要 `id`、`pattern`，可选 `attack-type`（默认 `PROBE`）、`severity`（默认 `MEDIUM`）、`description`、`sources`（不填=全来源生效） |

### 检测来源

默认全来源检测；`custom-rules[].sources` 可限定范围：`URI`、`QUERY`、`PARAMETER`、`HEADER`、`BODY`。

## 内置规则库

| 攻击类型 | 规则数 | 典型命中 |
|---|---|---|
| SQL 注入 | 7 | `1' OR '1'='1`、`union select`、`; DROP TABLE`、`SLEEP(5)`、注释收尾 |
| XSS | 8 | `<script>`、`onerror=`、`javascript:`、`data:text/html`、`srcdoc`、JSONP 回调注入 |
| 路径穿越 | 3 | `../`、`..%2f`、`/etc/passwd` |
| 命令注入 | 1 | `; wget`、`$(curl`、`` `rm -rf` `` |
| JNDI/Log4Shell | 2 | `${jndi:ldap://...}`、`${lower:...}` |
| SSRF | 4 | `169.254.169.254` 等元数据端点、`gopher://`/`dict://`、`file://`、内网 IP/localhost 目标 |
| fastjson autotype | 1 | `{"@type":"com.sun.rowset.JdbcRowSetImpl"}` 及 `L...;`、数组形式 |
| 扫描器 | 1 | sqlmap/nikto/nuclei 等 UA |
| 探测噪声 | 6 | `.php$`、`/wp-admin`、actuator/druid/swagger 管理路径、S3 桶枚举、`${7*7}` SSTI、header CRLF |

其中 SQL 注入的 `select ... from` 形状、裸 `on*=` 事件属性、`iframe/object` 标签等误报率较高的规则为 MEDIUM/LOW，默认只记录不拦截 —— 上线初期建议先 `monitor` 观察一周再切 `block`。同样为 MEDIUM 的还有内网 IP 目标（`ssrf-internal-target`，内网工具互调场景常见）与管理路径探测（`/actuator`、`/druid` 等，内部监控会误中，可用 `whitelist-paths` 放行自有监控流量）。

## 工作原理

```
请求 → RequestGuardFilter
         ├─ 白名单命中 → 直接放行
         ├─ 有界缓存请求体（BoundedBodyRequestWrapper，仅 text/json/xml/表单）
         ├─ 组装 HttpRequestSnapshot（method/uri/query/参数/头/body）
         ├─ DetectionEngine 对原始 + 递归解码后的文本逐条跑规则
         ├─ 无命中 / monitor 模式 / 命中低于阈值 → 放行（下游读到完整 body）
         └─ block 模式且命中达到阈值 → 403 + WARN 日志 + 事件发布
```

- **body 包装**：自定义 `BoundedBodyRequestWrapper` 只缓存前 1MB 字节，其余走流式透传；下游 Controller 的 `getInputStream()`/`getReader()` 始终能读到完整请求体
- **解码策略**：query 按 `+`→空格解码，其余位置 `+` 保持原样；畸形编码（如 `100%zz`）停止解码不抛异常
- **性能**：规则在引擎构造时编译一次，每请求只做匹配；单请求最多报告 5 条命中，控制日志和事件体积

## 模块结构

```
request-guard-spring
├── request-guard-core                       # 纯 Java 检测引擎（无 Servlet 依赖，三个版本共享）
├── request-guard-spring-boot2-starter       # Boot 2.x / javax.servlet
├── request-guard-spring-boot3-starter       # Boot 3.x / jakarta.servlet
├── request-guard-spring-boot4-starter       # Boot 4.x / jakarta.servlet
└── request-guard-sample                     # 演示应用（Boot 2，可直接 java -jar 运行）
```

## 构建

```bash
mvn clean install
```

一次构建会产出 core、三个 starter 与演示应用的全部 jar，并运行全部测试（当前 240 个：core 99 + 三个 starter 各 46 + 演示应用 3）。三个 starter 均编译为 Java 8 字节码（Boot 3/4 应用可直接引用），按宿主应用的 Servlet 命名空间选择对应模块；检测核心 core 与规则库在三个版本间完全共享，配置项与事件 API 无差异。

构建工具链需要 JDK 17+（Boot 3/4 模块依赖的 jakarta.servlet 6.x 是 Java 11+ 字节码，JDK 8 的 javac 无法读取）；若只需维护 core 与 Boot 2 版本，JDK 8 即可构建。

## 局限与路线图

- 规则引擎是纯正则特征库，不能替代商业 WAF；建议与网关层防护叠加使用
- 未实现词法分析检测器（类 libinjection）；`DetectionEngine` 的构造已预留扩展点，后续作为独立规则提供者接入
- 请求体仅检测 text/json/xml/表单，multipart 文件内容不检测
- 缺少基于 IP 的限速/拉黑——命中 IP 维度信息已在事件里，可在外层订阅实现

## License

Apache License 2.0，见 [LICENSE](LICENSE)。
