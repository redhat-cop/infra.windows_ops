# Windows STIG Execution Environment

Build the execution environment manually and push it to Quay:

```bash
ansible-builder build
# podman build -f context/Containerfile -t ansible-execution-env:latest context
podman tag ansible-execution-env:latest quay.io/redhat-cop/apd-ee-25-windows-stig:latest
podman push quay.io/redhat-cop/apd-ee-25-windows-stig:latest
```
