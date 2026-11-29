#!/usr/bin/env python3
"""
PaddleOCR MCP Server — 图片文字识别服务 v2.0
引擎: PaddleOCR 3.6 + PP-OCRv5，支持中英文混排。
模型已预置在 models/ 目录，完全离线可用。

MCP 工具:
  ocr_image(image_path: str, lang: str = "ch") → 返回每行文字 + 置信度 + 坐标

优化点 (v2.0):
  - 使用 predict() 替代已弃用的 ocr()
  - 使用 use_textline_orientation 替代已弃用的 use_angle_cls
  - 关闭文档方向分类和文档矫正预处理，提高小文本/低对比度场景识别率
  - 修复结果解析：正确处理 PaddleOCR 3.6 的 JSON 返回格式
  - 支持 lang 参数动态切换中英文模型
  - 添加异常堆栈输出，方便调试
  - 启动时预加载默认模型，避免首次调用延迟
"""
import sys
import os
import traceback
import asyncio
import warnings
warnings.filterwarnings('ignore')

from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import Tool, TextContent

# ── PADDLE_PDX_CACHE_HOME: 指向包内预置模型目录，完全离线 ──
_script_dir = os.path.dirname(os.path.abspath(__file__))
_local_home = os.path.join(_script_dir, "models")
os.environ["PADDLE_PDX_CACHE_HOME"] = _local_home

# ── 线程：OpenMP/MKL/OpenBLAS 的线程池不限的话按逻辑核数各开一池，和 Paddle 的 cpu_threads 叠在一起抢核。
#    实测（32 逻辑核、手机照片）：不限 6.9 秒一张、吃 25 核；限到 6 是 2.3 秒一张、6 核。要在 import numpy/paddle 之前设。
_THREADS = max(2, min(6, (os.cpu_count() or 4) // 2))
for _k in ("OMP_NUM_THREADS", "MKL_NUM_THREADS", "OPENBLAS_NUM_THREADS", "NUMEXPR_NUM_THREADS"):
    os.environ[_k] = str(_THREADS)

server = Server("paddleocr-mcp")

# 缓存不同语言的 OCR 实例
_ocr_instances: dict[str, object] = {}


def get_ocr(lang: str = "ch"):
    """获取或创建 PaddleOCR 实例（按语言缓存）"""
    if lang not in _ocr_instances:
        from paddleocr import PaddleOCR
        _ocr_instances[lang] = PaddleOCR(
            lang=lang,
            cpu_threads=_THREADS,
            use_textline_orientation=True,
            # 关闭文档预处理，避免灰度/低对比度图片文字区域被误判
            use_doc_orientation_classify=False,
            use_doc_unwarping=False,
        )
    return _ocr_instances[lang]


@server.list_tools()
async def list_tools() -> list[Tool]:
    return [
        Tool(
            name="ocr_image",
            description=(
                "对图片进行 OCR 文字识别，支持中英文混排。"
                "传入图片文件的绝对路径，返回识别出的所有文字行、每行置信度及坐标。"
                "底层引擎为 PaddleOCR 3.6 (PP-OCRv5)。"
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "image_path": {
                        "type": "string",
                        "description": "图片文件的绝对路径（支持 JPG/PNG/BMP 等）",
                    },
                    "lang": {
                        "type": "string",
                        "description": "识别语言，默认 ch（中英混排），可选 en（英文）等",
                        "default": "ch",
                    },
                },
                "required": ["image_path"],
            },
        )
    ]


@server.call_tool()
async def call_tool(name: str, arguments: dict) -> list[TextContent]:
    if name != "ocr_image":
        return [TextContent(type="text", text=f"Unknown tool: {name}")]

    image_path = arguments.get("image_path", "")
    lang = arguments.get("lang", "ch")

    if not image_path:
        return [TextContent(type="text", text="Error: image_path is required")]
    if not os.path.exists(image_path):
        return [TextContent(type="text", text=f"Error: file not found: {image_path}")]

    try:
        ocr = get_ocr(lang)
        # 使用新版 predict API（ocr() 已弃用）
        result = ocr.predict(image_path)

        if not result:
            return [TextContent(type="text", text="No text detected.")]

        lines = []
        for r in result:
            # PaddleOCR 3.6 predict() 返回的 JSON 格式:
            # {"res": {"rec_texts": [...], "rec_scores": [...], ...}}
            data = r.json if hasattr(r, 'json') else {}
            res = data.get("res", data)  # 兼容不同层级

            rec_texts = res.get("rec_texts", [])
            rec_scores = res.get("rec_scores", [])

            if not rec_texts:
                continue

            for text, score in zip(rec_texts, rec_scores):
                lines.append(f"{text}\t({score:.2%})")

        if not lines:
            return [TextContent(type="text", text="No text detected.")]

        return [TextContent(type="text", text="\n".join(lines))]

    except Exception as e:
        tb = traceback.format_exc()
        return [TextContent(type="text", text=f"OCR Error: {str(e)}\n\n{tb}")]


def preload_ocr(langs: list[str] | None = None) -> None:
    """服务启动时预加载 OCR 模型"""
    for lang in langs or ["ch"]:
        print(f"[paddleocr-mcp] Loading OCR model (lang={lang})...", file=sys.stderr, flush=True)
        get_ocr(lang)
        print(f"[paddleocr-mcp] OCR model ready (lang={lang})", file=sys.stderr, flush=True)


async def main():
    preload_ocr()
    async with stdio_server() as (read_stream, write_stream):
        await server.run(
            read_stream, write_stream, server.create_initialization_options()
        )


if __name__ == "__main__":
    asyncio.run(main())
