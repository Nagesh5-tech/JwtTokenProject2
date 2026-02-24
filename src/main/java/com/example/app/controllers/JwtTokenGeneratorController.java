package com.example.app.controllers;

import java.util.Date;

import javax.crypto.SecretKey;

import org.springframework.http.ResponseCookie;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

@RestController
@RequestMapping("/api")
public class JwtTokenGeneratorController {
public final SecretKey SIGNING_KEY=Keys.hmacShaKeyFor("kodnestultrasecurekeyforhashing123456789".getBytes());





@GetMapping("/generate")
public String generateCookies(@RequestParam String username,@RequestParam String role,HttpServletResponse res) {
String jwttoken=generateToken(username,role);
ResponseCookie cookie=ResponseCookie.from("authToken", jwttoken).httpOnly(true)
.secure(false).path("/").maxAge(3600).sameSite("none").build();
res.addHeader("Set-Cookie", cookie.toString());
return "JWT TOKEN SET AS A COOKIE GO AND CHECK";
}
public String generateToken(String username,String role) {
	String token=Jwts.builder().setSubject(username).claim("role", role)
			.setIssuedAt(new Date())
			.setExpiration(new Date(System.currentTimeMillis()+36000000))
			.signWith(SIGNING_KEY)
			.compact();
	return token;
}
@GetMapping("/regenerate")
public String regenerateCookie(HttpServletRequest req) {
	//get the cookies from the request and store in Cookie array
	Cookie arr[]=req.getCookies();
	//get the cookie value / jwt token by using cookie name(authToken).
	String jwtToken = null;
	if(arr[0].getName().equals("authToken")) {
		jwtToken=arr[0].getValue();
	}
	//call regenerateClaimsFromToken()
	String claims[]=regenerateClaimsFromToken(jwtToken);
	//traverse Sting[] and create a message using the contents of array
	String message="Hello User Your Username is - "+claims[0]+" And the role is - "+claims[1];
	//return the message as response.
	return message;
}

public String[] regenerateClaimsFromToken(String token) {
	//parse build the token
	//get Claims
	Claims claim=Jwts.parserBuilder().setSigningKey(SIGNING_KEY)
	.build().parseClaimsJws(token).getBody();
	//get username and role store in string array
	String arr[]=new String[2];
	arr[0]=claim.getSubject();
	arr[1]=claim.get("role",String.class);
	//return string array
	return arr;
}
}
