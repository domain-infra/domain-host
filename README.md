# Domain Host

A Debian host implementation for independently operated domains. Debian is a registered trademark of Software in the Public Interest, Inc. This project is independent of the Debian Project.

- [domain-host](implementation/domain-host/README.md)

## Development

Prepare the pinned Mise tools. Place the selected domain-tooling wheels in `.local/tooling/`. Check their hashes against the lock. Run `mise run ci` on Linux. Use the synthetic examples and tests before selecting site policy in a separate deployment.

Follow the [shared package instructions](AGENTS.md#shared-packages) before setup.

## License

Project code and documentation are available under the [MIT License](LICENSE).
External dependencies retain their own licenses.
