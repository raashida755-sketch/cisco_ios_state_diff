import os
import sys
import json
import asyncio
from typing import List, Dict, Any

from google import genai
from google.genai import types
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

SERVER_SCRIPT = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "lab-11-mcp-server", "netguard_mcp_server.py")
)
MODEL_NAME = "gemini-3.5-flash-lite"


def mcp_tools_to_gemini_declarations(mcp_tools) -> List[types.FunctionDeclaration]:
    """Convert MCP tool definitions dynamically into Google GenAI FunctionDeclarations."""
    declarations = []
    for tool in mcp_tools:
        schema = tool.input_schema or {"type": "object", "properties": {}}
        # Remove JSON Schema metadata fields that Gemini schema parser doesn't need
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
    return declarations


async def run_mcp_audit_agent(user_goal: str) -> None:
    api_key = os.environ.get("GEMINI_API_KEY")
    if not api_key:
        print("[ERROR] GEMINI_API_KEY environment variable is not set.")
        return

    gemini_client = genai.Client(api_key=api_key)

    server_params = StdioServerParameters(
        command=sys.executable,
        args=[SERVER_SCRIPT],
        env=os.environ.copy(),
    )

    print(f"[*] Spawning Lab 11 MCP Server over stdio:\n    {SERVER_SCRIPT}")
    async with stdio_client(server_params) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await session.initialize()

            # 1. Dynamic MCP Tool Discovery
            tools_response = await session.list_tools()
            gemini_decls = mcp_tools_to_gemini_declarations(tools_response.tools)
            print(f"[+] Discovered {len(gemini_decls)} MCP tools: {[d.name for d in gemini_decls]}")

            gemini_tools = [types.Tool(function_declarations=gemini_decls)]
            config = types.GenerateContentConfig(
                system_instruction=(
                    "You are an AI-Augmented Network Triage Agent connected to a read-only "
                    "Cisco IOS MCP server. Discover all inventory devices first, inspect each "
                    "device for configuration drift, and if any router has drifted, generate its "
                    "quarantined remediation plan. Never attempt to push configs directly; always "
                    "present the final audit summary and local HITL approval command clearly."
                ),
                tools=gemini_tools,
                temperature=0.1,
            )

            conversation: List[types.Content] = [
                types.Content(role="user", parts=[types.Part.from_text(text=user_goal)])
            ]

            print(f"\n[USER GOAL] {user_goal}\n")

            # 2. Autonomous Agent Tool-Calling Loop (max 8 turns safety cap)
            for turn in range(1, 9):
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
                    print("FINAL AGENT TRIAGE REPORT")
                    print("=" * 72)
                    print(response.text)
                    return

                # 3. Execute every MCP tool call requested by Gemini
                tool_response_parts = []
                for call in function_calls:
                    tool_name = call.name
                    tool_args = dict(call.args) if call.args else {}
                    print(f"[TURN {turn}] Agent calling MCP tool -> {tool_name}({tool_args})")

                    mcp_result = await session.call_tool(tool_name, arguments=tool_args)
                    raw_text = "\n".join(
                        block.text for block in mcp_result.content if hasattr(block, "text")
                    )
                    print(f"         MCP response <- {raw_text[:160]}{'...' if len(raw_text) > 160 else ''}")

                    tool_response_parts.append(
                        types.Part.from_function_response(
                            name=tool_name,
                            response={"result": raw_text},
                        )
                    )

                conversation.append(types.Content(role="user", parts=tool_response_parts))

            print("[WARNING] Reached max agent turns (8) without final response.")


if __name__ == "__main__":
    default_prompt = (
        "Audit our Cisco IOS router fleet for configuration drift against golden baselines "
        "and produce a quarantined remediation plan for any drifted device."
    )
    prompt = " ".join(sys.argv[1:]).strip() or default_prompt
    asyncio.run(run_mcp_audit_agent(prompt))
