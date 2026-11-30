# Pipeline CI/CD

Chaque changement doit passer le **lint**, `go vet`, le **build** et **100 % des
tests unitaires** avant d'arriver sur `main`. Ces contrôles tournent sur GitHub Actions :

| Où | Fichier | Quand | Ce que ça bloque |
| --- | --- | --- | --- |
| GitHub Actions | `.github/workflows/ci.yml` | chaque pull request, chaque push sur `main` | le merge dans `main` (avec la protection de branche, voir plus bas) |

Le format des messages de commit est vérifié à part par `commitlint.yml`
(convention `type: description`, ex. `feat: ...`, `fix: ...`).

## Workflow GitHub Actions (`ci.yml`)

Deux jobs en parallèle sur `ubuntu-latest` :

| Job | Ce qu'il lance |
| --- | --- |
| `lint` | `golangci-lint run ./...` (config dans `.golangci.yml`), sur le Go stable |
| `test` | sur Go 1.22 (version minimale de `go.mod`) : `go build ./...`, `go vet ./...`, `go test -race -count=1 ./...` |

Le résultat s'affiche en bas de chaque pull request ; les logs sont dans l'onglet
**Actions** du repo.

## Linter (`.golangci.yml`)

golangci-lint v2 avec les linters `standard` (`errcheck`, `govet`, `ineffassign`,
`staticcheck`, `unused`) et le formateur `gofmt`. La config est la même dans tous les
repos Go d'ODIN. La version est figée dans le workflow (`GOLANGCI_LINT_VERSION`) ;
pour avoir la même en local :

```sh
go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0
golangci-lint run ./...
```

Les erreurs de formatage se corrigent avec `gofmt -w .`. Une erreur volontairement
ignorée s'écrit explicitement : `_ = f()`.

## Protéger `main`

Le workflow ne fait que donner un statut ; c'est la protection de branche qui bloque
le merge. Un admin du repo la crée dans **Settings → Rules → Rulesets → New branch
ruleset** :

- Nom `protect-main`, enforcement **Active**, bypass list vide
- Target : **Include default branch**
- Règles :
  - Restrict deletions
  - Block force pushes
  - Require a pull request before merging
  - Require status checks to pass → ajouter `lint`, `test` et `commitlint`

Un check n'apparaît dans la liste qu'après avoir tourné au moins une fois sur le repo.

## Lancer les contrôles à la main

```sh
golangci-lint run ./...
go vet ./...
go test -race -count=1 ./...
```

Le détecteur de race (`-race`) a besoin de CGO et d'un compilateur C.
