package me.rainma22.dillydally.sslcert;

import java.time.Instant;
import java.time.format.DateTimeFormatter;

public class SuggestedWindowBean {
    private String start = DateTimeFormatter.ISO_INSTANT.format(Instant.MAX);
    private String end = DateTimeFormatter.ISO_INSTANT.format(Instant.MIN);

    public String getStart() {
        return start;
    }

    public void setStart(String start) {
        this.start = start;
    }

    public String getEnd() {
        return end;
    }

    public void setEnd(String end) {
        this.end = end;
    }
}
