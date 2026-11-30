BINARY  := mpvpn-vault
VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: all build clean test image boot-test sign kvm

all: build

build:
	CGO_ENABLED=0 go build -trimpath -ldflags '$(LDFLAGS)' -o $(BINARY) ./cmd/vault

test:
	go test ./...



# ISO (BIOS+UEFI, USB), qcow2 (KVM), PXE kernel+initramfs, iPXE script -> dist/  (needs root)
image:
	sudo env "PATH=$(PATH)" ./build/build-image.sh

# Ed25519 signature over dist/SHA256SUMS (MPVPN_SIGNING_KEY, as mpvpn-full build/release.sh)
sign:
	./scripts/sign-release.sh dist

# Boot every image variant in QEMU (KVM if available)
boot-test:
	python3 tests/qemu-boot-test.py --dist dist

# Run the ISO as a KVM VM with a persistent vault disk
kvm:
	./scripts/run-kvm.sh

clean:
	rm -f $(BINARY)
	sudo rm -rf .work dist
