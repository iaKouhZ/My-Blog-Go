-- L2 示例：只使用白名单宿主 API；HTML 片段仍会经过内核统一消毒出口。
blog.on("front_footer", function(ctx)
    local greeting = blog.option_get("greeting") or "Hello from Lua"
    local safe = blog.util.html_escape(greeting)
    return { html = '<div class="lua-hello"><p>' .. safe .. '</p><p>' .. blog.util.html_escape(ctx.site_name) .. '</p></div>' }
end)
