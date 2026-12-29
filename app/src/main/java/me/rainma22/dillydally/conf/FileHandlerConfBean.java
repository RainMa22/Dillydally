package me.rainma22.dillydally.conf;

import java.util.List;

import me.rainma22.dillydally.abstracts.Bean;

/**
 * FileHandlerConfBean
 */
public class FileHandlerConfBean extends Bean {
    private String directoryPath = ".";
    private List<String> excludes = List.of();

    public String getDirectoryPath() {
        return directoryPath;
    }

    public void setDirectoryPath(String directoryPath) {
        this.directoryPath = directoryPath;
    }

    public List<String> getExcludes() {
        return excludes;
    }

    public void setExcludes(List<String> excludes) {
        this.excludes = excludes;
    }
}
