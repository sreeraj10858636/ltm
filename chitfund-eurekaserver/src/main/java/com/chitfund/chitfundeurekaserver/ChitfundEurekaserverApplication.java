package com.chitfund.chitfundeurekaserver;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.cloud.netflix.eureka.server.EnableEurekaServer;

@EnableEurekaServer
@SpringBootApplication
public class ChitfundEurekaserverApplication {

    public static void main(String[] args) {
        SpringApplication.run(ChitfundEurekaserverApplication.class, args);
    }

}
