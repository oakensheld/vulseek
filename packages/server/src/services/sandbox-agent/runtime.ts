import { promises as fs } from "node:fs";
import path from "node:path";
import { execAsync } from "../../utils/process/execAsync";
import { configureSandboxAgentTraefikProxy } from "../scan/runtime/sandbox-agent-traefik";
import {
	createSandboxAgentRuntimeArtifacts,
	initializeSandboxAgentRuntimeFiles,
	persistSandboxAgentRuntimeMetadata,
} from "./persistence";
import type {
	PrepareSandboxAgentRuntimeResult,
	SandboxAgentProvider,
	StartSandboxAgentServerInput,
} from "./types";

const DEFAULT_SANDBOX_AGENT_CONTAINER_PORT = 2468;
const DEFAULT_SANDBOX_AGENT_STARTUP_TIMEOUT_MS = 15000;
const SANDBOX_AGENT_BOOTSTRAP_LOG_FILE_NAME =
	"sandbox-agent-runtime-bootstrap.log";

const escapeSingleQuotes = (value: string) => value.replace(/'/g, `'\\''`);

const buildShellExports = (pairs: string[]) =>
	pairs
		.map((pair) => {
			const index = pair.indexOf("=");
			const key = index === -1 ? pair : pair.slice(0, index);
			const value = index === -1 ? "" : pair.slice(index + 1);
			return `export ${key}='${escapeSingleQuotes(value)}'`;
		})
		.join("; ");

const coerceProvider = (provider: string): SandboxAgentProvider | null => {
	if (provider === "codex") {
		return "codex";
	}
	if (provider === "claude_code") {
		return "claude";
	}
	return null;
};

const appendSandboxBootstrapLog = async (
	stageDirPath: string,
	message: string,
) => {
	await fs
		.appendFile(
			path.join(stageDirPath, SANDBOX_AGENT_BOOTSTRAP_LOG_FILE_NAME),
			`[sandbox-agent-runtime] ${new Date().toISOString()} ${message}\n`,
			"utf-8",
		)
		.catch(() => {});
};

const withSandboxBootstrapLog = async <T>(
	stageDirPath: string,
	step: string,
	details: string,
	callback: () => Promise<T>,
): Promise<T> => {
	const startedAt = Date.now();
	await appendSandboxBootstrapLog(
		stageDirPath,
		`${step}_start${details ? ` ${details}` : ""}`,
	);
	try {
		const result = await callback();
		await appendSandboxBootstrapLog(
			stageDirPath,
			`${step}_done elapsed_ms=${Date.now() - startedAt}`,
		);
		return result;
	} catch (error) {
		await appendSandboxBootstrapLog(
			stageDirPath,
			`${step}_failed elapsed_ms=${Date.now() - startedAt} error=${
				error instanceof Error ? JSON.stringify(error.message) : JSON.stringify(String(error))
			}`,
		);
		throw error;
	}
};

const inspectContainerIpAddress = async (containerName: string) => {
	const { stdout } = await execAsync(
		`docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' ${containerName}`,
	);
	const value = stdout.trim();
	if (!value) {
		throw new Error(`Unable to resolve container IP for ${containerName}`);
	}
	return value;
};

const waitForSandboxAgentHealth = async (baseUrl: string) => {
	const deadline = Date.now() + DEFAULT_SANDBOX_AGENT_STARTUP_TIMEOUT_MS;
	let lastError = "";

	while (Date.now() < deadline) {
		for (const pathname of ["/health", "/v1/health"]) {
			try {
				const response = await fetch(`${baseUrl}${pathname}`);
				if (response.ok) {
					return;
				}
				lastError = `HTTP ${response.status} from ${pathname}`;
			} catch (error) {
				lastError =
					error instanceof Error
						? error.message
						: "Unknown health check failure";
			}
		}
		await new Promise((resolve) => setTimeout(resolve, 500));
	}

	throw new Error(
		`Timed out waiting for sandbox-agent health check (${lastError || "no response"})`,
	);
};

const chooseSandboxAgentPort = (networkMode: StartSandboxAgentServerInput["networkMode"]) => {
	if (networkMode !== "host") {
		return DEFAULT_SANDBOX_AGENT_CONTAINER_PORT;
	}
	return 20000 + Math.floor(Math.random() * 30000);
};

const waitForSandboxAgentHealthInContainer = async (
	containerName: string,
	baseUrl: string,
) => {
	const script = [
		`deadline=$((SECONDS + ${Math.ceil(DEFAULT_SANDBOX_AGENT_STARTUP_TIMEOUT_MS / 1000)}))`,
		"last_error=''",
		"while [ \"$SECONDS\" -lt \"$deadline\" ]; do",
		"  for pathname in /health /v1/health; do",
		`    if curl -fsS --max-time 2 '${baseUrl}'\"$pathname\" >/dev/null 2>/tmp/dokploy-sandbox-agent-health.err; then exit 0; fi`,
		"    last_error=$(cat /tmp/dokploy-sandbox-agent-health.err 2>/dev/null || true)",
		"  done",
		"  sleep 0.5",
		"done",
		"echo \"Timed out waiting for sandbox-agent health check (${last_error:-no response})\" >&2",
		"exit 1",
	].join("\n");
	await execAsync(
		`docker exec ${containerName} bash -lc '${escapeSingleQuotes(script)}'`,
	);
};

const startSandboxAgentServerInContainer = async (
	input: StartSandboxAgentServerInput,
) => {
	const artifacts = createSandboxAgentRuntimeArtifacts(input.stageDirPath);
	const serverPort = chooseSandboxAgentPort(input.networkMode);

	await fs
		.writeFile(
			path.join(input.stageDirPath, SANDBOX_AGENT_BOOTSTRAP_LOG_FILE_NAME),
			"",
			"utf-8",
		)
		.catch(() => {});
	await withSandboxBootstrapLog(
		input.stageDirPath,
		"initialize_runtime_files",
		"",
		() => initializeSandboxAgentRuntimeFiles(artifacts),
	);

	const exportLines = buildShellExports([
		`HOME=${input.homeDir || "/root"}`,
		"SANDBOX_AGENT_REQUIRE_PREINSTALL=1",
		...(input.envPairs || []),
	]);

	const stagePidPath = path.posix.join(
		input.stageDirInContainer,
		artifacts.pidFileName,
	);
	const stageLogPath = path.posix.join(
		input.stageDirInContainer,
		artifacts.serverLogFileName,
	);

	await withSandboxBootstrapLog(
		input.stageDirPath,
		"cleanup_stage_pid",
		"",
		() =>
			execAsync(
				`docker exec ${input.containerName} bash -lc "mkdir -p '${input.stageDirInContainer}' && if [ -s '${stagePidPath}' ]; then kill \\$(cat '${stagePidPath}') 2>/dev/null || true; fi && rm -f '${stagePidPath}'"`,
			),
	);
	await withSandboxBootstrapLog(
		input.stageDirPath,
		"pkill_existing_server",
		"",
		() =>
				execAsync(
					`docker exec ${input.containerName} bash -lc "pkill -f '[s]andbox-agent server --no-token --host 0.0.0.0 --port ' 2>/dev/null || true"`,
				),
	);
	await withSandboxBootstrapLog(
		input.stageDirPath,
		"start_server_process",
		"",
		() =>
				execAsync(
					`docker exec ${input.containerName} bash -lc ": > '${stageLogPath}' && ${exportLines}${exportLines ? "; " : ""}nohup sandbox-agent server --no-token --host 0.0.0.0 --port ${serverPort} > '${stageLogPath}' 2>&1 < /dev/null & echo \\$! > '${stagePidPath}'"`,
				),
	);

	const containerLocalHost = "127.0.0.1";
	const baseUrl = `http://${containerLocalHost}:${serverPort}`;
	await withSandboxBootstrapLog(
		input.stageDirPath,
		"wait_for_health_in_container",
		`base_url=${baseUrl}`,
		() => waitForSandboxAgentHealthInContainer(input.containerName, baseUrl),
	);
	const traefikProxy = await withSandboxBootstrapLog(
		input.stageDirPath,
		"configure_traefik_proxy",
		"",
		async () => {
			if (input.networkMode === "host") {
				return { baseUrl };
			}
			try {
				const containerIp = await inspectContainerIpAddress(input.containerName);
				return await configureSandboxAgentTraefikProxy({
					routeId: input.containerName,
					targetHost: containerIp,
					targetPort: serverPort,
				});
			} catch {
				return { baseUrl };
			}
		},
	);

	return {
		artifacts,
		server: {
			baseUrl,
			publicBaseUrl: traefikProxy.baseUrl,
			host: containerLocalHost,
			port: serverPort,
		},
	};
};

export const stopSandboxAgentServerInContainer = async (input: {
	containerName: string;
}) => {
	const script = [
		`server_pattern='[s]andbox-agent server --no-token --host 0.0.0.0 --port ${DEFAULT_SANDBOX_AGENT_CONTAINER_PORT}'`,
		`server_pattern_any='[s]andbox-agent server --no-token --host 0.0.0.0 --port '`,
		"agent_process_pattern='[a]gent_processes/'",
		"driver_pattern='[s]andbox-agent-driver\\.mjs'",
		"echo '[sandbox-agent-stop] before'",
		'pgrep -af "$server_pattern_any" || true',
		'pgrep -af "$agent_process_pattern" || true',
		'pgrep -af "$driver_pattern" || true',
		'pkill -TERM -f "$server_pattern_any" 2>/dev/null || true',
		'pkill -TERM -f "$agent_process_pattern" 2>/dev/null || true',
		'pkill -TERM -f "$driver_pattern" 2>/dev/null || true',
		"for i in {1..20}; do",
		'  if ! pgrep -f "$server_pattern_any" >/dev/null && ! pgrep -f "$agent_process_pattern" >/dev/null && ! pgrep -f "$driver_pattern" >/dev/null; then exit 0; fi',
		"  sleep 0.1",
		"done",
		'pkill -KILL -f "$server_pattern_any" 2>/dev/null || true',
		'pkill -KILL -f "$agent_process_pattern" 2>/dev/null || true',
		'pkill -KILL -f "$driver_pattern" 2>/dev/null || true',
		"echo '[sandbox-agent-stop] after'",
		'pgrep -af "$server_pattern_any" || true',
		'pgrep -af "$agent_process_pattern" || true',
		'pgrep -af "$driver_pattern" || true',
	].join("\n");
	try {
		const { stdout, stderr } = await execAsync(
			`docker exec ${input.containerName} bash -lc '${escapeSingleQuotes(script)}'`,
		);
		if (stdout.trim() || stderr.trim()) {
			console.log(
				`[sandbox-agent-stop] container=${input.containerName}\n${stdout}${stderr}`,
			);
		}
	} catch (error) {
		console.warn(
			`[sandbox-agent-stop] failed container=${input.containerName}: ${
				error instanceof Error ? error.message : String(error)
			}`,
		);
	}
};

export const prepareSandboxAgentRuntime = async (input: {
	containerName: string;
	stageDirPath: string;
	stageDirInContainer: string;
		provider: string;
		envPairs?: string[];
		homeDir?: string;
		reuseExisting?: boolean;
		networkMode?: "host";
	}): Promise<PrepareSandboxAgentRuntimeResult> => {
	const normalizedProvider = coerceProvider(input.provider);
	if (!normalizedProvider) {
		throw new Error(
			`sandbox-agent does not support provider '${input.provider}'`,
		);
	}

	if (input.reuseExisting) {
		const artifacts = createSandboxAgentRuntimeArtifacts(input.stageDirPath);
		try {
			const metadata = JSON.parse(
				await fs.readFile(artifacts.metadataPath, "utf-8"),
			) as PrepareSandboxAgentRuntimeResult & { runtime?: string };
			if (metadata.server?.baseUrl) {
				await withSandboxBootstrapLog(
					input.stageDirPath,
					"reuse_existing_health_check",
					`base_url=${metadata.server.baseUrl}`,
					() => waitForSandboxAgentHealth(metadata.server.baseUrl),
				);
				return {
					artifacts,
					server: metadata.server,
				};
			}
		} catch {}
	}

	const result = await startSandboxAgentServerInContainer({
		containerName: input.containerName,
		stageDirPath: input.stageDirPath,
		stageDirInContainer: input.stageDirInContainer,
		envPairs: input.envPairs,
		homeDir: input.homeDir,
	});

	await withSandboxBootstrapLog(
		input.stageDirPath,
		"persist_runtime_metadata",
		`provider=${normalizedProvider}`,
		() =>
			persistSandboxAgentRuntimeMetadata({
				artifacts: result.artifacts,
				server: result.server,
				provider: normalizedProvider,
			}),
	);

	return result;
};
