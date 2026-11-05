#!/usr/bin/env bash
# 自签证书工具链（计划 http-proxy T3）：根 CA + 逐域叶子证书。
# 用法: selfsign.sh ca <证书目录>
#       selfsign.sh leaf <证书目录> <域名|IPv4>
# 纪律（计划钉死）: argv 传参、位置参数全引号、无字符串插值命令构造；
#   先写 tmp 再 mv 原子入库；失败非零退出并在 stderr 输出中文原因。
# ca 幂等：ca.crt/ca.key 存在即跳过；leaf 在 CA 缺失时自动 bootstrap。
set -euo pipefail

usage() {
  echo "用法: selfsign.sh ca|leaf <证书目录> [域名|IPv4]" >&2
  exit 2
}

# 根 CA：存在即跳过（幂等），否则自签 10 年 v3 CA 并原子入库。
gen_ca() {
  local crt="${dir}/ca.crt"
  local key="${dir}/ca.key"
  if [ -f "$crt" ] && [ -f "$key" ]; then
    return 0
  fi
  mkdir -p -- "$dir"
  # openssl 3.x：一条 -addext 只承载一个扩展（逗号会被当作该扩展的 config 名值对解析），
  # 故钉死的扩展集按 -addext 逐条传入，语义与计划逐字等值。
  openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -subj "/CN=atlas-network-local-CA" \
    -keyout "${key}.tmp" -out "${crt}.tmp" \
    || {
      rm -f -- "${key}.tmp" "${crt}.tmp"
      echo "根CA生成失败" >&2
      exit 1
    }
  mv -f -- "${key}.tmp" "$key"
  mv -f -- "${crt}.tmp" "$crt"
}

# 叶子：CSR 带 subjectAltName（IPv4 字面量走 IP:，其余走 DNS:），
# CA 签署 820 天、-copy_extensions copy 把 SAN 复制进证书。
gen_leaf() {
  local name="${1:-}"
  if [ -z "$name" ]; then
    usage
  fi
  gen_ca
  local san
  if [[ "$name" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    san="IP:${name}"
  else
    san="DNS:${name}"
  fi
  local key="${dir}/${name}.key"
  local crt="${dir}/${name}.crt"
  local csr="${dir}/${name}.csr.tmp"
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "${key}.tmp" \
    || {
      rm -f -- "${key}.tmp"
      echo "叶子私钥生成失败: ${name}" >&2
      exit 1
    }
  openssl req -new -key "${key}.tmp" -subj "/CN=${name}" \
    -addext "subjectAltName=${san}" -out "${csr}" \
    || {
      rm -f -- "${key}.tmp" "${csr}"
      echo "叶子CSR生成失败: ${name}" >&2
      exit 1
    }
  openssl x509 -req -in "${csr}" -CA "${dir}/ca.crt" -CAkey "${dir}/ca.key" \
    -CAcreateserial -copy_extensions copy -days 820 -out "${crt}.tmp" \
    || {
      rm -f -- "${key}.tmp" "${csr}" "${crt}.tmp"
      echo "叶子签发失败: ${name}" >&2
      exit 1
    }
  rm -f -- "${csr}"
  mv -f -- "${key}.tmp" "$key"
  mv -f -- "${crt}.tmp" "$crt"
}

# 默认证书页：SAN = 固定 127.0.0.1 + 追加 IP 参数（域列表含 IP 条目时由换表回调重签）。
gen_default() {
  shift 2
  gen_ca
  local san="IP:127.0.0.1"
  local ip
  for ip in "$@"; do
    if [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
      san="${san},IP:${ip}"
    fi
  done
  local key="${dir}/default.key"
  local crt="${dir}/default.crt"
  local csr="${dir}/default.csr.tmp"
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "${key}.tmp" \
    || { rm -f -- "${key}.tmp"; echo "默认叶私钥生成失败" >&2; exit 1; }
  openssl req -new -key "${key}.tmp" -subj "/CN=default" \
    -addext "subjectAltName=${san}" -out "${csr}" \
    || { rm -f -- "${key}.tmp" "${csr}"; echo "默认叶CSR生成失败" >&2; exit 1; }
  openssl x509 -req -in "${csr}" -CA "${dir}/ca.crt" -CAkey "${dir}/ca.key" \
    -CAcreateserial -copy_extensions copy -days 820 -out "${crt}.tmp" \
    || { rm -f -- "${key}.tmp" "${csr}" "${crt}.tmp"; echo "默认叶签发失败" >&2; exit 1; }
  rm -f -- "${csr}"
  mv -f -- "${key}.tmp" "$key"
  mv -f -- "${crt}.tmp" "$crt"
}

cmd="${1:-}"
dir="${2:-}"
case "$cmd" in
  ca)
    if [ -z "$dir" ]; then
      usage
    fi
    gen_ca
    ;;
  leaf)
    if [ -z "$dir" ]; then
      usage
    fi
    gen_leaf "${3:-}"
    ;;
  default)
    if [ -z "$dir" ]; then
      usage
    fi
    gen_default "$@"
    ;;
  *)
    usage
    ;;
esac
