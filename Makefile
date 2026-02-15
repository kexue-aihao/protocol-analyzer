# protocol-analyzer for Debian/Ubuntu (Linux)
# 依赖: libpcap-dev, go

PREFIX ?= /usr/local
BINARY = protocol-analyzer

.PHONY: build install clean deps

build:
	go build -o $(BINARY) .

install: build
	install -m 755 $(BINARY) $(PREFIX)/bin/

clean:
	rm -f $(BINARY)

deps:
	# Debian/Ubuntu: 安装 libpcap 开发库
	sudo apt-get update
	sudo apt-get install -y libpcap-dev
