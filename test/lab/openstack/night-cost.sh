#!/bin/sh
# What other traffic costs: the median time of a connection, and of a question over UDP,
# to the machine itself, in nanoseconds. Five times each.
#
#   night-cost NAME
for proto in tcp udp; do
	for _ in 1 2 3 4 5; do
		echo "$1 $proto $(/usr/local/bin/unlisted -measure -proto "$proto")" >>/var/log/night/cost
	done
done
