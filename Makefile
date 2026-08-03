.PHONY: build setcap run test vet

BIN := portscanner

build:
	go build -o $(BIN) .

setcap: build
	./scripts/setcap.sh ./$(BIN)

run: build
	./$(BIN)

test:
	go test ./...

vet:
	go vet ./...
