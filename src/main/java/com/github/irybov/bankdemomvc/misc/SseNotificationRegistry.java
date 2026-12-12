package com.github.irybov.bankdemomvc.misc;

import java.io.IOException;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import org.springframework.stereotype.Component;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

@Component
public class SseNotificationRegistry {

    private final Map<String, SseEmitter> emitters = new ConcurrentHashMap<>();

    public SseEmitter register(String phone) {
        SseEmitter emitter = new SseEmitter(180_000L);

        SseEmitter previous = emitters.put(phone, emitter);
        if (previous != null) {
            previous.complete();
        }

        emitter.onCompletion(() -> emitters.remove(phone, emitter));
        emitter.onTimeout(() -> {
            emitters.remove(phone, emitter);
            emitter.complete();
        });
        emitter.onError(e -> emitters.remove(phone, emitter));

        return emitter;
    }

    public void send(String phone, String jsonPayload) {
        SseEmitter emitter = emitters.get(phone);
        if (emitter == null) return;
        try {
            synchronized (emitter) {emitter.send(SseEmitter.event().data(jsonPayload));}
        }
        catch (IOException | IllegalStateException exc) {emitters.remove(phone, emitter);}
    }

    public void complete(String phone) {
        SseEmitter emitter = emitters.remove(phone);
        if (emitter != null) emitter.complete();
    }
    
}
