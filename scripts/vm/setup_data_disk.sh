#!/usr/bin/env bash
# Phase 12: encrypt the VM's second disk (/dev/sdb, 20 GB, empty) with LUKS2 and mount it at
# /srv/data. Personal data at rest (database, uploaded files, log exports, Loki) moves onto it.
#
#     sudo bash scripts/vm/setup_data_disk.sh
#
# Run it yourself: cryptsetup asks for the passphrase on your terminal, and nobody else sees it.
# Keep the passphrase somewhere safe (a password manager): without it the data cannot be read,
# by design. After every reboot unlock the disk with scripts/vm/unlock_data.sh.
set -euo pipefail
DEV=/dev/sdb
NAME=sentinel-data
[ "$(id -u)" -eq 0 ] || { echo "Run with sudo." >&2; exit 1; }

size=$(lsblk -bdno SIZE "$DEV")
[ "$size" -gt 15000000000 ] && [ "$size" -lt 30000000000 ] || { echo "$DEV is not the 20 GB data disk; stopping." >&2; exit 1; }
if mountpoint -q /srv/data; then echo "/srv/data is already mounted."; exit 0; fi

if cryptsetup isLuks "$DEV"; then
    echo "$DEV is already encrypted (LUKS)."
else
    if [ -n "$(blkid -o value -s TYPE "$DEV" 2>/dev/null)" ] || [ -n "$(lsblk -no NAME "$DEV" | tail -n +2)" ]; then
        echo "$DEV already holds data (filesystem or partitions); refusing to erase it." >&2
        exit 1
    fi
    echo "This ERASES $DEV (the empty 20 GB data disk) and encrypts it. Type YES to continue:"
    read -r answer
    [ "$answer" = "YES" ] || { echo "Cancelled."; exit 1; }
    cryptsetup luksFormat --type luks2 --cipher aes-xts-plain64 --key-size 512 \
        --hash sha512 --pbkdf argon2id --label sentinel-data "$DEV"
fi

cryptsetup open "$DEV" "$NAME"
if [ -z "$(blkid -o value -s TYPE /dev/mapper/$NAME 2>/dev/null)" ]; then
    mkfs.ext4 -q -L sentinel-data /dev/mapper/$NAME
fi
mkdir -p /srv/data
mount -o nodev,nosuid,noexec /dev/mapper/$NAME /srv/data
chmod 0711 /srv/data

# Not unlocked automatically at boot (the VM runs headless): the stack fails closed until an
# administrator unlocks the disk.
grep -q "^$NAME " /etc/crypttab 2>/dev/null || echo "$NAME $DEV none luks,noauto" >> /etc/crypttab
grep -q " /srv/data " /etc/fstab || echo "/dev/mapper/$NAME /srv/data ext4 nodev,nosuid,noexec,noauto 0 2" >> /etc/fstab

cryptsetup status "$NAME" | sed -n '1,6p'
echo "Encrypted data disk mounted at /srv/data."
