# Windows CIS Level 2 Execution Environment

This image intentionally does not bundle `infra.windows_ops`. AAP installs the
collection and its dependencies from the project's `collections/requirements.yml`;
those project requirements take precedence over any collection copied into the
image.

Build the execution environment manually and push it to Quay:

```bash
ansible-builder build
# podman build -f context/Containerfile -t ansible-execution-env:latest context
podman tag ansible-execution-env:latest quay.io/redhat-cop/apd-ee-25-windows-cis-l2:latest
podman push quay.io/redhat-cop/apd-ee-25-windows-cis-l2:latest
```
