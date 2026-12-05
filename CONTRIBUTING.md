# Contributing

Use Go 1.23 or newer. Keep the Go module dependency-free and changes focused on the declared scope.

```sh
gofmt -w .
go vet ./...
go test -race -count=10 ./...
go build ./...
```

Include accepted and rejected-input tests. Preserve deterministic reports, resource limits, safe defaults, and documented exit behavior. Use synthetic fixtures, not production data, credentials, private paths, or real customer records. Keep source files free of explanatory comments; document behavior in the README and reference guide. Project files use English and no decorative emoji.

The animated README captures are demonstrations, not benchmark evidence. Do not make universal safety or compatibility claims from passing tests. Report vulnerabilities privately as described in SECURITY.md. Publication is a maintainer decision.
