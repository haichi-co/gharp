# linux/arm64 manifest of myoung34/github-runner ubuntu-noble (runner 2.338.2), verified in #3 and #6.
# CI overrides BASE only for an amd64 probe copy of the same release; the
# deployed image is always built from this default.
ARG BASE=docker.io/myoung34/github-runner@sha256:88b207ee728a50a43bbdd66af5d8c5e93ff88a01713a3928b4d58718ae0ad92f
FROM ${BASE}

USER root
COPY --chown=0:0 entrypoint /gharp/entrypoint
# The agent runs the root read-only; the entrypoint copies the runner into the
# lease's volume. A new empty volume copies /runner-state's owner and mode.
# No links to state files here: the runner reads a dangling link as an
# existing file and crashes (seen in CI on #78).
RUN chown 0:0 /gharp /gharp/entrypoint \
	&& chmod 0755 /gharp /gharp/entrypoint \
	&& install -d -o 1001 -g 1001 -m 0700 /runner-state

# The base image keeps the tool cache in /opt/hostedtoolcache, on the read-only
# root, where actions/setup-node and the other setup actions cannot write. Put
# it in the job's work directory in the lease's volume, which is writable,
# executable and fresh for every job.
ENV AGENT_TOOLSDIRECTORY=/runner-state/_work/_tool

USER 1001:1001
ENTRYPOINT ["/gharp/entrypoint"]
