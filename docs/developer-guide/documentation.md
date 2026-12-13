# Documentation

The project documentation is built with [MkDocs](https://www.mkdocs.org) and the [Material for MkDocs](https://github.com/squidfunk/mkdocs-material) theme.

## Setup

Install the theme and [mike](https://github.com/jimporter/mike). `mkdocs-material` installs MkDocs as a dependency. The devenv shell already provides both.

```console
$ pip install mkdocs-material mike
```

## Local Development

All documentation source files are located in the `docs` directory, and the configuration file `mkdocs.yml` is located in the project root.

To run the documentation site locally, execute the command below from the project root:

```console
$ mkdocs serve
```

This command will start a development server (usually accessible at `http://127.0.0.1:8000`), which automatically reloads upon source file changes.

## Versioned Docs

The published site keeps one version of the docs per minor release, deployed to the `gh-pages` branch with mike:

- `/X.Y/` holds the docs of the newest `X.Y.Z` release, and the version badge shows its exact patch, such as `1.8.2`.
- `dev` holds the docs of `main`, updated on every push that changes the docs.
- `latest` is an alias of the newest minor release, and the site root redirects to it.
- Only the 10 newest minor versions are kept.

The workflows deploy these, so you don't run mike yourself. The version badge only shows on a mike deployment, not in `mkdocs serve`. To preview it, build your working copy into a local branch and serve that branch:

```console
$ mike deploy --branch docs-preview --title dev dev
$ mike serve --branch docs-preview
```

The preview branch has no default version, so open `http://localhost:8000/dev/`. Delete the preview branch with `git branch -D docs-preview` when you are done.

## When to Update the Docs

Update the docs when a change adds, removes, or renames a config option, or changes user-observable runtime behavior. Pure refactors and internal changes don't need a doc update.

Where each topic goes:

- `docs/user-guide/`: config options and runtime behavior.
- `docs/getting-started/`: install, quick start, and introduction.
- `docs/developer-guide/`: build, test, lint, and commit workflow.
