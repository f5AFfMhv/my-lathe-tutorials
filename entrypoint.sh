#!/bin/bash

socat TCP-LISTEN:4243,bind=0.0.0.0,reuseaddr,fork TCP:127.0.0.1:4242 &
lathe serve
