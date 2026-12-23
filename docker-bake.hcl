# The published images: release.yml runs "docker buildx bake --push".

variable "VERSION" {
  default = "dev"
}

variable "REVISION" {
  default = "unknown"
}

# The builder named in the provenance: the URL of the release run.
variable "BUILDER_ID" {
  default = ""
}

group "default" {
  targets = ["minimal", "extra", "full"]
}

target "_image" {
  context   = "."
  platforms = ["linux/amd64", "linux/arm64", "linux/arm/v7"]
  args = {
    VERSION  = VERSION
    REVISION = REVISION
  }
  attest = ["type=provenance,mode=max,builder-id=${BUILDER_ID}"]
}

target "minimal" {
  inherits = ["_image"]
  target   = "minimal"
  tags = [
    "modem7/network-multitool:${VERSION}",
    "ghcr.io/modem7/network-multitool:${VERSION}",
  ]
}

target "extra" {
  inherits = ["_image"]
  target   = "extra"
  tags = [
    "modem7/network-multitool:${VERSION}-extra",
    "ghcr.io/modem7/network-multitool:${VERSION}-extra",
  ]
}

target "full" {
  inherits = ["_image"]
  target   = "full"
  tags = [
    "modem7/network-multitool:${VERSION}-full",
    "ghcr.io/modem7/network-multitool:${VERSION}-full",
  ]
}
