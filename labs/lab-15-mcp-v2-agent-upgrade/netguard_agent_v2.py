import os
import sys
import asyncio
import argparse
from typing import List

from google import genai
from google.genai import types
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

SERVER_V2_SCRIPT = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "lab-13-mcp-resources-prompts", "netguard_mcp_v2_server.py")
)
MODEL_NAME = "gemini-3.5-flash-lite"


def build_gemini_declarations(mcp_tools) -> List[types.FunctionDeclaration]:
    """Convert MCP v2 tool schemas to Gemini FunctionDeclarations + a resource reader bridge."""
    declarations = []
    for tool in mcp_tools:
        schema = tool.input_schema or {"type": "object", "properties": {}}
        clean_schema = {
            "type": schema.get("type", "object"),
            "properties": schema.get("properties", {}),
        }
        if "required" in schema:
            clean_schema["required"] = schema["required"]

        declarations.append(
            types.FunctionDeclaration(
                name=tool.name,
                description=tool.description or "",
                parameters=clean_schema,
            )
        )

    # Bridge tool allowing Gemini to read any MCP Resource URI advertised by the server
    declarations.append(
        types.FunctionDeclaration(
            name="read_mcp_resource",
            description=(
                "Read a structured MCP Resource URI exposed by the server "
                "(e.g., 'netguard://policy/guardrails' or 'baseline://R1', 'baseline://R2')."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "uri": {
                        "type": "string",
                        "description": "The exact MCP resource URI to read.",
                    }
                },
                "required": ["uri"],
            },
        )
    )
    return declarations


async def run_mcp_v2_agent(prompt_name: str, prompt_args: dict) -> None:
    api_key = os.environ.get("GEMINI_API_KEY")
    if not api_key:
        print("[ERROR] GEMINI_API_KEY environment variable is not set.")
        return

    gemini_client = genai.Client(api_key=api_key)
    server_params = StdioServerParameters(
        command=sys.executable,
        args=[SERVER_V2_SCRIPT],
        env=os.environ.copy(),
    )

    print(f"[*] Spawning Lab 13 MCP v2 Server over stdio:\n    {SERVER_V2_SCRIPT}")
    async with stdio_client(server_params) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await session.initialize()

            # 1. Discover Tools, Resources, Resource Templates, and Prompts
            tools_resp = await session.list_tools()
            res_resp = await session.list_resources()
            tmpl_resp = await session.list_resource_templates()
            prompts_resp = await session.list_prompts()

            static_uris = [str(r.uri) for r in res_resp.resources]
            template_uris = [t.uri_template for t in tmpl_resp.resource_templates]
            available_prompts = [p.name for p in prompts_resp.prompts]

            print(f"[+] Tools:     {[t.name for t in tools_resp.tools]}")
            print(f"[+] Resources: {static_uris} | Templates: {template_uris}")
            print(f"[+] Prompts:   {available_prompts}")

            # 2. Fetch Standardized NOC Runbook Prompt directly from MCP Server
            prompt_result = await session.get_prompt(prompt_name, arguments=prompt_args)
            runbook_text = "\n".join(
                msg.content.text
                for msg in prompt_result.messages
                if hasattr(msg.content, "text")
            )
            print(f"\n[*] Loaded MCP Prompt '{prompt_name}' ({len(runbook_text)} chars)\n")

            gemini_decls = build_gemini_declarations(tools_resp.tools)
            config = types.GenerateContentConfig(
                system_instruction=(
                    "You are an AI-Augmented Network Architect connected to NetGuard MCP v2. "
                    f"Available static resource URIs: {static_uris}. "
                    f"Available URI templates: {template_uris}. "
                    "Use 'read_mcp_resource' to inspect policy/baselines and MCP tools for live checks. "
                    "Never attempt to push configuration changes; stop at the local HITL quarantine boundary."
                ),
                tools=[types.Tool(function_declarations=gemini_decls)],
                temperature=0.1,
            )

            conversation: List[types.Content] = [
                types.Content(role="user", parts=[types.Part.from_text(text=runbook_text)])
            ]

            # 3. Autonomous Agent Loop (max 10 turns)
            for turn in range(1, 11):
                response = gemini_client.models.generate_content(
                    model=MODEL_NAME,
                    contents=conversation,
                    config=config,
                )
                candidate = response.candidates[0]
                conversation.append(candidate.content)

                function_calls = [
                    part.function_call
                    for part in candidate.content.parts
                    if part.function_call
                ]

                if not function_calls:
                    print("=" * 72)
                    print("FINAL MCP v2 NOC TRIAGE REPORT")
                    print("=" * 72)
                    print(response.text)
                    return

                tool_response_parts = []
                for call in function_calls:
                    fn_name = call.name
                    fn_args = dict(call.args) if call.args else {}

                    if fn_name == "read_mcp_resource":
                        uri = fn_args.get("uri", "")
                        print(f"[TURN {turn}] Agent reading MCP Resource -> {uri}")
                        res_data = await session.read_resource(uri)
                        raw_text = "\n".join(
                            block.text for block in res_data.contents if hasattr(block, "text")
                        )
                    else:
                        print(f"[TURN {turn}] Agent calling MCP Tool    -> {fn_name}({fn_args})")
                        tool_data = await session.call_tool(fn_name, arguments=fn_args)
                        raw_text = "\n".join(
                            block.text for block in tool_data.content if hasattr(block, "text")
                        )

                    print(f"         MCP response <- {raw_text[:140]}{'...' if len(raw_text) > 140 else ''}")
                    tool_response_parts.append(
                        types.Part.from_function_response(
                            name=fn_name,
                            response={"result": raw_text},
                        )
                    )

                conversation.append(types.Content(role="user", parts=tool_response_parts))

            print("[WARNING] Reached max agent turns (10) without final report.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Lab 15: NetGuard MCP v2 Agent Client")
    parser.add_argument(
        "--prompt",
        choices=["noc_fleet_drift_audit", "single_router_incident_triage"],
        default="noc_fleet_drift_audit",
        help="Server-side MCP prompt template to execute.",
    )
    parser.add_argument("--device", default="R2", help="Target device for single-router triage.")
    parser.add_argument("--ticket", default="INC-1042", help="Ticket ID for incident triage.")
    args = parser.parse_args()

    if args.prompt == "single_router_incident_triage":
        p_args = {"device_name": args.device, "ticket_id": args.ticket}
    else:
        p_args = {"priority_focus": "routing and security"}

    asyncio.run(run_mcp_v2_agent(args.prompt, p_args))
