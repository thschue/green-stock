# green-stock

Tracks the green coffee in BeanScale storage

https://green-stock.i.learncloudnative.eu

## Development

```bash
go test ./...
docker build -t green-stock .
docker run --rm -p 8080:8080 green-stock
```

Open http://localhost:8080.

## Deployment

`deploy/` is synced by Argo CD into the namespace `green-stock` (Application in the GitOps repo).
CI pushes `ghcr.io/thschue/green-stock:main` on every push to `main`;
release-please creates release PRs, and every release adds an image tagged with its version.
