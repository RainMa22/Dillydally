package me.rainma22.dillydally.conf;

import me.rainma22.dillydally.abstracts.Bean;

/**
 * Configuration bean for {@code ClientSideHandler}.
 */
public class ClientSideHandlerConfBean extends Bean {
    private String filePath = "index.html";

    public String getFilePath() {
        return filePath;
    }

    public void setFilePath(String filePath) {
        this.filePath = filePath;
    }
}
