# Atlas-Network
高性能多设备互联代理程序

# 核心框架
- tokio
- ntex-rs

# 运行设备
- 安卓
- linux
- windows

# 基本功能
## IP地址获取
- 提供本机ip地址查询的函数，并过滤掉回环地址，分类为ipv4-局域/ipv4-公网/ipv6-局域/ipv6-公网地址返回
- 提供Command命令使用nmap -sn -n 的ip扫描模式，扫描地址并尝试连接1025端口获取信息
## 主线程0
- std主线程0处理基本线程管理
## 线程1
- 线程1的端口号固定为1025，可以被其它设备通过http请求发现
- std线程1提供程序框架的web服务，描述本机信息，以及新增或者关闭web服务端口（不能关闭自己）
- 线程1提供其它设备向此设备注册信息和查询信息的端口
## 其它线程
- [deprecated]每一个std线程控制一个web端口的功能，被线程1控制开启和关闭
- 通过共享状态池 (Data Registry)等方式动态新增和关闭端口
- 这个web 端口提供从其它端口转发的能力，并支持不停机关闭端口的动态修改
- 或者对特定网络提供cros支持

---

# STEP2
## 功能实现：
- route: add_port_service 输入port：服务端口，target ：转发的目标地址（v4,v6）和端口号；直接流式转发零拷贝实现最大性能，如果原端口被我们的程序占用则覆盖掉原来的规则
- route: delete_port_service
- route: view_rules 列出所有活动的转发规则

---

# STEP3
## 本机端口描述 devices_port.yaml
- 本机名称
- 本机公开服务描述[(Port,Info)]
## 默认转发端口描述 default_port.yaml
- 模式
- 端口和目标地址
---

# STEP4 动态转发
- [Deprecated]基于设备名称+本机公开服务描述 dynport.yaml 
- 配置文件描述设备名-服务-本地端口号来绑定
- 通过其它设备的描述文件的json解析来动态变更目标地址
- 提供post json方法来变更 /update_dynport
---

# STEP5 ip扫描
- tools.rs
- 使用command ，通过nmap扫描活动ip
- 对于活动ip，尝试从1025端口获取信息（考虑从前端再次发送指令）
- 本机ip工具 (local-ip-address) 获取本机的ip地址
---

# STPE6 定义前端SCOPE
- 配置跨域支持
- / 路径直接访问html 由vite编译
- LOG
---

# STEP7 配置标准文件目录

---

# STEP8 动态转发重写
## 合并到default_port.yaml
## 当地址为域名时，优先尝试匹配本机记录的动态ip地址

---

# Todo
## 使用pingora 
- 提供https加密
- 提供通用cookies

## VPS 模式
- 设备信息注册和读取
## IP 扫描 
 