#!/bin/bash
# 造一个 64MB 的测试 E01：MBR + 一个 NTFS 分区（2048 扇区起），含一个正常文件和一个已删除文件
set -e
W=/root/e01test
rm -rf "$W"; mkdir -p "$W"; cd "$W"
truncate -s 64M disk.img
printf 'label: dos\nstart=2048, type=7\n' | sfdisk -q disk.img
truncate -s $((64*1024*1024 - 2048*512)) part.img
mkntfs -F -Q -q -L TESTVOL -p 2048 -H 255 -S 63 part.img
mkdir -p /mnt/t
ntfs-3g part.img /mnt/t
mkdir -p /mnt/t/Users/lihh/Documents
echo "account: lihh, phone: 13800138000" > /mnt/t/Users/lihh/Documents/notes.txt
echo "this file was deleted" > /mnt/t/Users/lihh/Documents/to_delete.txt
sync
rm /mnt/t/Users/lihh/Documents/to_delete.txt
sync
umount /mnt/t
dd if=part.img of=disk.img bs=512 seek=2048 conv=notrunc status=none
ewfacquire -u -q -t "$W/test" -C CASE1 -D selftest -E 1 -e examiner -N none -f encase6 -c fast -S 1GiB disk.img
ls -la "$W"
mkdir -p /mnt/d/Forensics/tmp/selftest
cp "$W/test.E01" /mnt/d/Forensics/tmp/selftest/
echo "copied to D:\\Forensics\\tmp\\selftest\\test.E01"
