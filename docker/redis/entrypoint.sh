#!/bin/sh
# Builds the Redis ACL file from the Docker secret at start-up, so the password is never
# on the command line or in the image. The default user is disabled.
set -eu
PW="$(cat /run/secrets/redis_password)"
umask 077
cat > /tmp/users.acl <<ACL
user default off
user lms on >${PW} ~* &* +@all -@admin -@dangerous +info
ACL
exec redis-server /usr/local/etc/redis/redis.conf --aclfile /tmp/users.acl
