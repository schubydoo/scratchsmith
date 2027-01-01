---
default: patch
---

#### `unpack` reads the AWS Lambda base images

The layers of these images, such as `public.ecr.aws/lambda/python:3.12`, have a directory entry with an empty name, which stands for the root of the image. `unpack` exited `1` with `its name is empty`, and now reads the entry as `./`, as Docker and podman do. An empty name still exits `1` on any other entry, after an empty GNU long name, or beside `./` or a second empty name in the same layer.
