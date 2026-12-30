package me.rainma22.dillydally.abstracts;


import me.rainma22.dillydally.handler.HandlerRegistry;

public interface DillyDallyExtension {
    void onLoad(HandlerRegistry handlerRegistry);
}