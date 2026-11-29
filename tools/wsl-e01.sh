#!/bin/bash
# WSL 方式挂载 E01（ewfmount + mmls + 只读 loop 挂载），在 WSL Ubuntu 里以 root 运行。
# 在 Windows（pi 的 bash / PowerShell）里这样调用：
#   wsl -d Ubuntu -u root -- bash /mnt/d/Forensics/tools/wsl-e01.sh mount   "D:/case/xxx.E01"
#   wsl -d Ubuntu -u root -- bash /mnt/d/Forensics/tools/wsl-e01.sh status
#   wsl -d Ubuntu -u root -- bash /mnt/d/Forensics/tools/wsl-e01.sh deleted "D:/case/xxx.E01" [分区起始扇区]
#   wsl -d Ubuntu -u root -- bash /mnt/d/Forensics/tools/wsl-e01.sh umount  [镜像名]   # 不写镜像名就全部卸载
# 挂载后在 Windows 资源管理器里打开：\\wsl.localhost\Ubuntu\mnt\ewf\<镜像名>\p<编号>
# 文章里的三个坑这里都处理了：
#   1) mmls 的扇区号带前导零，shell 会当成八进制 → 用 10# 强制十进制；
#   2) ntfs-3g 的 offset 参数在 ewf 虚拟盘上不生效 → 先 losetup -r -o 建只读 loop 设备再挂；
#   3) 同一个 ewf1 不能直接挂两个分区 → 每个分区单独一个 loop 设备。
set -u
cmd=${1:-help}; arg=${2:-}; arg2=${3:-}

to_wsl() { case "$1" in [A-Za-z]:*) wslpath -u "$1" ;; *) echo "$1" ;; esac; }
img_name() { local n; n=$(basename "$1"); n=${n%.*}; echo "${n//[^A-Za-z0-9_-]/_}"; }

ewf_open() {   # $1=镜像路径 → 打印虚拟裸盘路径（E01 走 ewfmount；dd/raw 直接用镜像文件本身）
  local img name base ext
  img=$(to_wsl "$1"); [ -f "$img" ] || { echo "找不到镜像：$img" >&2; return 1; }
  name=$(img_name "$img"); base=/mnt/ewf/$name
  ext=$(echo "${img##*.}" | tr 'A-Z' 'a-z')
  case "$ext" in
    e01|ex01|l01|s01)
      mkdir -p "$base/raw"
      if ! mountpoint -q "$base/raw"; then
        ewfmount "$img" "$base/raw" >/dev/null || { echo "ewfmount 失败" >&2; return 1; }
      fi
      echo "$base/raw/ewf1" ;;
    dd|raw|img|bin|001|ima)
      mkdir -p "$base"; echo "$img" ;;
    vmdk|vhd|vhdx|vdi|qcow2)
      echo "WSL 这条路只支持 E01 和 dd/raw 镜像；$ext 请用 dissect（target-info / target-query / target-fs）" >&2; return 1 ;;
    *)
      echo "不认识的镜像格式：.$ext（WSL 这条路支持 E01 和 dd/raw）" >&2; return 1 ;;
  esac
}

partitions() {  # $1=裸盘 → 每行：编号 起始扇区 描述（不含 Meta / 未分配）
  mmls "$1" 2>/dev/null | awk '$1 ~ /^[0-9]+:$/ && $2 !~ /Meta|-------/ && $3 ~ /^[0-9]+$/ {
      idx=$1; sub(":","",idx); desc=""; for(i=6;i<=NF;i++) desc=desc" "$i; print idx+0, $3, desc }'
}

case "$cmd" in
  mount)
    disk=$(ewf_open "$arg") || exit 1
    base=/mnt/ewf/$(img_name "$(to_wsl "$arg")")
    echo "虚拟裸盘：$disk"
    mmls "$disk" 2>/dev/null || echo "（没有分区表，按整盘一个文件系统处理）"
    plist=$(partitions "$disk"); [ -z "$plist" ] && plist="0 0 整盘"
    while read -r idx start desc; do
      off=$(( 10#$start * 512 ))
      sig=$(dd if="$disk" bs=1 skip=$(( off + 3 )) count=8 status=none 2>/dev/null)
      dir="$base/p$idx"
      if [ "$sig" = "-FVE-FS-" ]; then echo "p$idx（起始扇区 $((10#$start))，$desc）：BitLocker 加密分区，跳过（WSL 挂不了；材料里找到恢复密钥或口令后用 dx tools/volkey.py add 只读解开，文件并进 files.tsv）"; continue; fi
      mountpoint -q "$dir" && { echo "p$idx 已挂载：$dir"; continue; }
      loop=$(losetup -r -o "$off" --show -f "$disk") || { echo "p$idx：losetup 失败"; continue; }
      mkdir -p "$dir"
      if mount -o ro "$loop" "$dir" 2>/dev/null || mount -t ntfs-3g -o ro "$loop" "$dir" 2>/dev/null; then
        echo "p$idx（起始扇区 $((10#$start))，$desc）→ $dir   Windows：\\\\wsl.localhost\\Ubuntu${dir//\//\\}"
      else
        losetup -d "$loop"; rmdir "$dir" 2>/dev/null
        echo "p$idx（起始扇区 $((10#$start))，$desc）：不是可挂载的文件系统，跳过"
      fi
    done <<< "$plist"
    ;;
  status)
    mount | grep -E '/mnt/ewf/' || echo "当前没有挂载的镜像"
    losetup -a | grep -E 'ewf1' || true
    ;;
  deleted)   # 用 TSK 列出已删除文件（-r 递归 -d 只看删除 -p 全路径）
    disk=$(ewf_open "$arg") || exit 1
    if [ -n "$arg2" ]; then starts="$arg2"; else starts=$(partitions "$disk" | awk '{print $2}'); [ -z "$starts" ] && starts=0; fi
    for s in $starts; do
      echo "=== 分区起始扇区 $((10#$s)) ==="
      fls -r -d -p -o "$((10#$s))" "$disk" 2>/dev/null || echo "（该分区 fls 无结果或不是 TSK 支持的文件系统）"
    done
    echo "恢复内容：wsl -d Ubuntu -u root -- icat -o <起始扇区> $disk <inode> > 输出文件"
    ;;
  umount)
    targets=/mnt/ewf/*; [ -n "$arg" ] && targets=/mnt/ewf/$(img_name "$arg")
    for base in $targets; do
      [ -d "$base" ] || continue
      for dir in "$base"/p*; do
        [ -d "$dir" ] || continue
        loop=$(findmnt -n -o SOURCE "$dir" 2>/dev/null)
        umount "$dir" 2>/dev/null; [ -n "$loop" ] && losetup -d "$loop" 2>/dev/null; rmdir "$dir" 2>/dev/null
      done
      for l in $(losetup -a | grep "$base/raw/ewf1" | cut -d: -f1); do losetup -d "$l"; done
      if [ -d "$base/raw" ]; then fusermount -u "$base/raw" 2>/dev/null || umount "$base/raw" 2>/dev/null; fi
      rmdir "$base/raw" "$base" 2>/dev/null
      echo "已卸载：$base"
    done
    ;;
  *)
    sed -n '2,9p' "$0"
    ;;
esac
