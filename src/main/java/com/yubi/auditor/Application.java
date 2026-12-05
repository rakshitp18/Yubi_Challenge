package com.yubi.auditor;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

@SpringBootApplication
public class Application {

    private static final Set<String> CLI_COMMANDS = Set.of("audit", "benchmark", "train", "gen-samples", "all");

    public static void main(String[] args) throws Exception {
        if (args.length > 0 && CLI_COMMANDS.contains(args[0])) {
            int code = CliRunner.run(args);
            System.exit(code);
            return;
        }
        List<String> springArgs = new ArrayList<>();
        for (int i = 0; i < args.length; i++) {
            String arg = args[i];
            if ("serve".equals(arg)) {
                continue;
            }
            if ("--host".equals(arg) && i + 1 < args.length) {
                springArgs.add("--server.address=" + args[++i]);
            } else if ("--port".equals(arg) && i + 1 < args.length) {
                springArgs.add("--server.port=" + args[++i]);
            } else {
                springArgs.add(arg);
            }
        }
        SpringApplication.run(Application.class, springArgs.toArray(String[]::new));
    }
}
