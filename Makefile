.PHONY: check fuzz

check:
	test -z "$$(gofmt -l .)"
	go vet ./...
	go test ./...

fuzz:
	go test ./internal/bgp -fuzz FuzzParse -fuzztime 20s
