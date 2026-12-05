"""动态扩展工具插件目录。

任何放置在本目录下的 ``*.py`` 模块（文件名不以 ``_`` 开头），只要定义了
``BaseTool`` 或 ``BaseCLITool`` 的具体子类且 ``enabled = True``，
在 ``ToolRegistry`` 初始化或调用 ``POST /api/tools/reload`` 时都会被自动发现并注册。
"""
